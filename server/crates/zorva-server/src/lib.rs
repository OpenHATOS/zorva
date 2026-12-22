//! `OpenHATOS` MDM HTTP Web API (`zorva-server`).
//!
//! Backed by PostgreSQL via `sqlx` (with an in-memory backend for isolated unit tests),
//! serving device fleet and package/security advisory data to the static Nuxt Web UI
//! and processing sync requests from `mdm-serviced`.

pub mod admin_auth;
mod agent_details;
mod alert_digest;
mod alert_schedule;
mod alerts;
mod api_schema;
pub mod audit_integrity;
mod audit_syslog;
pub mod backup;
pub mod bootstrap_alloc;
mod checks_store;
mod commands;
pub mod deep_scan;
mod device_reports;
mod enrollment;
mod exceptions;
mod firewall_approval;
mod fleet;
mod isolation;
pub mod mesh;
mod oidc_binding;
mod oidc_verify;
mod packs;
mod protection_events;
pub mod rbac;
mod reports;
mod shutdown;
mod telemetry;
pub mod tenancy;
mod tls;
mod webhook_outbox;
mod webhooks;

pub use admin_auth::{OidcConfig, RouteZone, ensure_bootstrap_token, route_classification};

use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State, connect_info::ConnectInfo},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _};
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tower_http::{
    compression::CompressionLayer,
    cors::{AllowOrigin, CorsLayer},
    limit::RequestBodyLimitLayer,
    timeout::TimeoutLayer,
    trace::TraceLayer,
};
use utoipa::OpenApi as _;
use uuid::Uuid;
use zorva_core::{
    CertRenewRequest, CertRenewResponse, CsrEnrollRequest, CsrEnrollResponse, DeviceCa, DeviceId,
    DeviceRecord, DeviceSpec, DeviceStatus, EncryptionBackend, EnrollmentState,
    EscrowRecoveryKeyRequest, EscrowRecoveryKeyResponse, FirmwareInventory, FlatpakInventory,
    FormFactor, POLICY_BUNDLE_SCHEMA_VERSION, PackageInventory, Platform, PolicyBundlePayload,
    PolicySigningKey, ProblemDetails, RecoveryKeyAuditEvent, RevealRecoveryKeyRequest,
    RevealRecoveryKeyResponse, RevokeDeviceResponse, SyncRequest, SyncResponse, TamperEvent,
    TamperEventKind, TrustedPolicyKey, UnenrollTokenIssueRequest, UnenrollTokenResponse,
    UnenrollVerifyRequest, UnenrollVerifyResponse, generate_escrow_master_key,
    generate_random_token, hash_token_hex, open_recovery_key, seal_recovery_key, validate_hostname,
    verify_device_csr,
};

/// Configuration for the `zorva-server` HTTP server.
#[derive(Debug, Clone)]
pub struct ApiConfig {
    /// Socket address to listen on.
    pub bind_addr: SocketAddr,
    /// PostgreSQL connection URL (e.g., `postgres://mdm:secret@localhost:5432/mdm`).
    pub database_url: Option<String>,
    /// Allowed CORS origins for browser clients (e.g., the static Nuxt UI).
    pub cors_origins: Vec<String>,
    /// Optional shared bootstrap token for CSR enrollment.
    pub enrollment_token: Option<String>,
    /// Optional Ed25519 signing key used to sign policy bundles (ephemeral if omitted).
    pub policy_signing_key: Option<Arc<PolicySigningKey>>,
    /// Optional Ed25519 CA used to issue and verify mTLS device client certificates.
    pub device_ca: Option<Arc<DeviceCa>>,
    /// Server certificate and private key used for HTTPS with device mTLS.
    pub tls_files: Option<TlsFiles>,
    /// Build output for the optional administrator console.
    pub console_dir: Option<PathBuf>,
    /// Optional signer shared with the relay service.
    pub relay_signer: Option<zorva_core::relay::RelayTicketSigner>,
    /// Optional enrollment-only public listener settings.
    pub public_enroll: Option<PublicEnrollConfig>,
    /// Optional deep scan object store settings; deep scan is off when `None`.
    pub deep_scan: Option<deep_scan::config::DeepScanConfig>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 8080)),
            database_url: None,
            cors_origins: vec!["http://localhost:3000".to_owned()],
            enrollment_token: None,
            policy_signing_key: None,
            device_ca: None,
            tls_files: None,
            console_dir: None,
            relay_signer: None,
            public_enroll: None,
            deep_scan: None,
        }
    }
}

/// PEM file paths for the HTTPS listener.
#[derive(Debug, Clone)]
pub struct TlsFiles {
    /// Server certificate chain.
    pub certificate: std::path::PathBuf,
    /// Server private key.
    pub private_key: std::path::PathBuf,
}

#[derive(Debug, Clone)]
struct StoredDevice {
    record: DeviceRecord,
    packages: Option<PackageInventory>,
    flatpak: Option<FlatpakInventory>,
    firmware: Option<FirmwareInventory>,
    policy_sequence: u64,
    last_confirmed_check_state: Option<zorva_core::DeviceState>,
}

#[derive(Debug, Clone)]
struct StoredUnenrollToken {
    device_id: DeviceId,
    expires_at: DateTime<Utc>,
    used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct StoredDeviceCert {
    device_id: DeviceId,
    fingerprint_sha256: String,
    not_after: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    /// SHA-256 of the device identity public key, when the certificate records one.
    identity_sha256: Option<String>,
}

#[derive(Debug, Clone)]
struct StoredRecoveryEscrow {
    device_id: DeviceId,
    key_id: String,
    volume_path: String,
    sealed_key: String,
}

#[derive(Debug, Default)]
struct MemoryStore {
    devices: HashMap<DeviceId, StoredDevice>,
    unenroll_tokens: HashMap<String, StoredUnenrollToken>,
    tamper_events: HashMap<DeviceId, Vec<TamperEvent>>,
    protection_events: HashMap<DeviceId, Vec<zorva_core::ProtectionEvent>>,
    webhook_outbox: HashMap<Uuid, webhook_outbox::MemoryDelivery>,
    certificates: HashMap<String, StoredDeviceCert>,
    // fingerprint, last observed time, and start of the current fingerprint period
    certificate_usage: HashMap<DeviceId, (String, DateTime<Utc>, DateTime<Utc>)>,
    recovery_key_escrows: HashMap<String, StoredRecoveryEscrow>,
    recovery_key_audit: HashMap<DeviceId, Vec<RecoveryKeyAuditEvent>>,
    admin_auth: admin_auth::AdminAuthMemory,
    deep_scan: deep_scan::store::DeepScanMemory,
    checks: checks_store::MemoryChecksState,
    packs: packs::MemoryPacksState,
    isolation: isolation::MemoryIsolationState,
    commands: HashMap<DeviceId, Vec<zorva_core::SignedRemoteCommand>>,
    fleet: fleet::MemoryFleetState,
    exceptions: exceptions::MemoryExceptionsState,
    alerts: alerts::MemoryAlertsState,
    enrollment: enrollment::MemoryEnrollmentState,
    bootstrap: bootstrap_alloc::MemoryBootstrapState,
    mesh: mesh::MemoryMeshState,
    device_reports: HashMap<DeviceId, Vec<device_reports::MemoryDeviceReport>>,
    browser_telemetry: telemetry::browser::BrowserTelemetryMemory,
    tenancy: tenancy::MemoryTenancyState,
}

#[derive(Debug, Clone)]
enum DeviceStore {
    Postgres(PgPool),
    Memory(Arc<RwLock<MemoryStore>>),
}

/// Shared application state passed into Axum handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    store: DeviceStore,
    enrollment_token: Option<String>,
    signing_keys: Arc<RwLock<Vec<Arc<PolicySigningKey>>>>,
    device_ca: Arc<DeviceCa>,
    escrow_master_key: [u8; 32],
    audit_integrity_key: [u8; 32],
    oidc: Option<OidcConfig>,
    oidc_jwks_cache: Arc<oidc_verify::JwksCache>,
    relay_signer: Option<zorva_core::relay::RelayTicketSigner>,
    public_enroll: Option<Arc<PublicEnrollConfig>>,
    wireguard_host: Arc<dyn bootstrap_alloc::WireGuardHostBackend>,
    telemetry: Option<Arc<telemetry::o2::O2Client>>,
    telemetry_ingest: Arc<telemetry::ingest::IngestState>,
    browser_telemetry: Arc<telemetry::browser::BrowserTelemetryState>,
    deep_scan: Option<Arc<deep_scan::config::DeepScanConfig>>,
    lookup_addresses: Arc<deep_scan::lookup::Addresses>,
    lookup_limits: Arc<deep_scan::lookup::DeviceLimits>,
    command_hub: Arc<commands::CommandStreamHub>,
}

/// Settings for the enrollment-only public listener and `WireGuard` bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicEnrollConfig {
    /// Address the enrollment-only listener binds to.
    pub bind_addr: SocketAddr,
    /// Public HTTPS origin that the enrollment code advertises.
    pub origin: String,
    /// Server `WireGuard` public key, Base64 encoded.
    pub server_public_key_b64: String,
    /// Server `WireGuard` UDP endpoint, for example `203.0.113.5:51820`.
    pub endpoint: String,
    /// Private HTTPS origin used after the tunnel is up.
    pub private_management_url: String,
    /// Additional management IP addresses that overlay allocation must reserve.
    pub private_management_ips: Vec<std::net::IpAddr>,
    /// Optional server `WireGuard` interface that receives enrollment peers.
    pub wireguard_interface: Option<String>,
    /// Optional certificate and key for the enrollment-only listener.
    ///
    /// The public origin is often served by a certificate for its public name
    /// while the main listener uses a certificate for a private address.
    pub tls_files: Option<TlsFilePaths>,
}

/// Certificate paths for one listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFilePaths {
    /// PEM certificate chain.
    pub certificate: std::path::PathBuf,
    /// PEM private key.
    pub private_key: std::path::PathBuf,
}

fn parse_private_management_ips(value: Option<&str>) -> Result<Vec<std::net::IpAddr>, String> {
    let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
        return Ok(Vec::new());
    };
    value
        .split(',')
        .map(|part| {
            let address = part.trim().parse::<std::net::IpAddr>().map_err(|_| {
                "ZORVA_PRIVATE_MANAGEMENT_IPS must contain comma-separated IP addresses".to_owned()
            })?;
            if address.is_unspecified() || address.is_multicast() {
                return Err(
                    "ZORVA_PRIVATE_MANAGEMENT_IPS must contain unicast addresses".to_owned(),
                );
            }
            Ok(crate::mesh::normalize_management_address(address))
        })
        .collect()
}

impl PublicEnrollConfig {
    /// Reads the public enrollment settings from the environment.
    ///
    /// # Errors
    ///
    /// Returns an error if a required value is missing or malformed.
    pub fn from_env() -> Result<Option<Self>, String> {
        let Ok(bind) = std::env::var("ZORVA_PUBLIC_ENROLL_BIND") else {
            return Ok(None);
        };
        let value = |name: &str| {
            std::env::var(name)
                .ok()
                .filter(|item| !item.trim().is_empty())
                .ok_or_else(|| format!("{name} is required when ZORVA_PUBLIC_ENROLL_BIND is set"))
        };
        let bind_addr = bind
            .parse::<SocketAddr>()
            .map_err(|err| format!("ZORVA_PUBLIC_ENROLL_BIND: {err}"))?;
        let private_management_ips = match std::env::var("ZORVA_PRIVATE_MANAGEMENT_IPS") {
            Ok(value) => parse_private_management_ips(Some(&value))?,
            Err(std::env::VarError::NotPresent) => Vec::new(),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err("ZORVA_PRIVATE_MANAGEMENT_IPS must be valid UTF-8".to_owned());
            }
        };
        let config = Self {
            bind_addr,
            origin: value("ZORVA_PUBLIC_ENROLL_ORIGIN")?,
            server_public_key_b64: value("ZORVA_WIREGUARD_PUBLIC_KEY")?,
            endpoint: value("ZORVA_WIREGUARD_ENDPOINT")?,
            private_management_url: value("ZORVA_PRIVATE_MANAGEMENT_URL")?,
            private_management_ips,
            wireguard_interface: std::env::var("ZORVA_WIREGUARD_INTERFACE")
                .ok()
                .filter(|name| !name.trim().is_empty()),
            tls_files: match (
                std::env::var("ZORVA_PUBLIC_ENROLL_TLS_CERT_PATH"),
                std::env::var("ZORVA_PUBLIC_ENROLL_TLS_KEY_PATH"),
            ) {
                (Ok(certificate), Ok(private_key)) => Some(TlsFilePaths {
                    certificate: certificate.into(),
                    private_key: private_key.into(),
                }),
                (Err(_), Err(_)) => None,
                _ => {
                    return Err(
                        "set both ZORVA_PUBLIC_ENROLL_TLS_CERT_PATH and ZORVA_PUBLIC_ENROLL_TLS_KEY_PATH"
                            .to_owned(),
                    );
                }
            },
        };
        config.validate()?;
        Ok(Some(config))
    }

    /// Validates settings before the public listener can issue bootstrap payloads.
    ///
    /// # Errors
    ///
    /// Returns an error naming a malformed or unsupported configuration value.
    pub fn validate(&self) -> Result<(), String> {
        validate_enrollment_origin("ZORVA_PUBLIC_ENROLL_ORIGIN", &self.origin, false)?;
        validate_enrollment_origin(
            "ZORVA_PRIVATE_MANAGEMENT_URL",
            &self.private_management_url,
            true,
        )?;
        if self.private_management_ips.iter().any(|address| {
            !management_ip_in_overlay(crate::mesh::normalize_management_address(*address))
        }) {
            return Err(
                "ZORVA_PRIVATE_MANAGEMENT_IPS must be inside the bootstrap overlay routes"
                    .to_owned(),
            );
        }
        if !STANDARD
            .decode(&self.server_public_key_b64)
            .is_ok_and(|key| key.len() == 32 && key.iter().any(|byte| *byte != 0))
        {
            return Err(
                "ZORVA_WIREGUARD_PUBLIC_KEY must be a nonzero base64-encoded 32-byte key"
                    .to_owned(),
            );
        }
        if !zorva_core::mesh::valid_wireguard_endpoint(&self.endpoint) {
            return Err(
                "ZORVA_WIREGUARD_ENDPOINT must be an IP address or DNS name with a nonzero port"
                    .to_owned(),
            );
        }
        if self.wireguard_interface.as_ref().is_some_and(|name| {
            name.is_empty()
                || name.len() > 15
                || name == "."
                || name == ".."
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        }) {
            return Err("ZORVA_WIREGUARD_INTERFACE is not a valid interface name".to_owned());
        }
        Ok(())
    }
}

fn management_ip_in_overlay(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            let octets = ip.octets();
            octets[0] == 100 && (64..=127).contains(&octets[1])
        }
        std::net::IpAddr::V6(ip) => {
            let segments = ip.segments();
            segments[0] == 0xfd7a && segments[1] == 0
        }
    }
}

fn validate_enrollment_origin(name: &str, value: &str, private: bool) -> Result<(), String> {
    let invalid =
        || format!("{name} must be an HTTPS origin without credentials, path, query, or fragment");
    if value
        .bytes()
        .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
    {
        return Err(invalid());
    }
    let url = reqwest::Url::parse(value).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.port() == Some(0)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    if private {
        let host = url
            .host_str()
            .unwrap_or_default()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = host.parse::<std::net::IpAddr>()
            && !management_ip_in_overlay(ip)
        {
            return Err(format!(
                "{name} IP must be inside the bootstrap overlay routes"
            ));
        }
    }
    Ok(())
}

impl Default for AppState {
    fn default() -> Self {
        Self::in_memory(None)
    }
}

impl AppState {
    /// Creates an in-memory [`AppState`] suitable for unit tests and local dev without Postgres.
    #[must_use]
    pub fn in_memory(enrollment_token: Option<String>) -> Self {
        Self::in_memory_with_signing_key(enrollment_token, generate_ephemeral_signing_key())
    }

    /// Creates an in-memory [`AppState`] with an explicit Ed25519 [`PolicySigningKey`].
    #[must_use]
    pub fn in_memory_with_signing_key(
        enrollment_token: Option<String>,
        signing_key: Arc<PolicySigningKey>,
    ) -> Self {
        Self::in_memory_with_keys(
            enrollment_token,
            signing_key,
            generate_ephemeral_device_ca(),
        )
    }

    /// Creates an in-memory [`AppState`] with explicit policy signing key and device CA.
    #[must_use]
    pub fn in_memory_with_keys(
        enrollment_token: Option<String>,
        signing_key: Arc<PolicySigningKey>,
        device_ca: Arc<DeviceCa>,
    ) -> Self {
        let escrow_master_key = load_escrow_master_key();
        let audit_integrity_key = audit_integrity::derive_audit_integrity_key(&escrow_master_key);
        Self {
            store: DeviceStore::Memory(Arc::new(RwLock::new(MemoryStore::default()))),
            enrollment_token,
            signing_keys: Arc::new(RwLock::new(vec![signing_key])),
            device_ca,
            escrow_master_key,
            audit_integrity_key,
            oidc: OidcConfig::from_env(),
            oidc_jwks_cache: oidc_verify::JwksCache::new(),
            relay_signer: None,
            public_enroll: None,
            wireguard_host: Arc::new(bootstrap_alloc::SystemWireGuardHostBackend::default()),
            telemetry: None,
            telemetry_ingest: Arc::default(),
            browser_telemetry: Arc::default(),
            deep_scan: None,
            lookup_addresses: Arc::default(),
            lookup_limits: Arc::default(),
            command_hub: Arc::default(),
        }
    }

    /// Returns this state with deep scan enabled for the given object store.
    #[must_use]
    pub fn with_deep_scan(mut self, config: deep_scan::config::DeepScanConfig) -> Self {
        self.deep_scan = Some(Arc::new(config));
        self
    }

    /// Creates an in-memory [`AppState`] with an explicit [`OidcConfig`] for integration tests.
    #[must_use]
    pub fn in_memory_with_oidc(oidc: OidcConfig) -> Self {
        Self {
            oidc: Some(oidc),
            ..Self::default()
        }
    }

    /// Connects to PostgreSQL, runs embedded migrations, and returns an [`AppState`].
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] if connecting or running migrations fails.
    pub async fn connect_postgres(
        database_url: &str,
        enrollment_token: Option<String>,
        signing_key: Option<Arc<PolicySigningKey>>,
        device_ca: Option<Arc<DeviceCa>>,
    ) -> Result<Self, sqlx::Error> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .acquire_timeout(Duration::from_secs(5))
            .idle_timeout(Duration::from_secs(300))
            .connect(database_url)
            .await?;

        sqlx::migrate!("./migrations").run(&pool).await?;
        packs::seed_postgres_packs(&pool).await?;

        let active_key = signing_key.unwrap_or_else(generate_ephemeral_signing_key);
        let ca = device_ca.unwrap_or_else(generate_ephemeral_device_ca);
        let escrow_master_key = load_escrow_master_key();
        let audit_integrity_key = audit_integrity::derive_audit_integrity_key(&escrow_master_key);

        Ok(Self {
            store: DeviceStore::Postgres(pool),
            enrollment_token,
            signing_keys: Arc::new(RwLock::new(vec![active_key])),
            device_ca: ca,
            escrow_master_key,
            audit_integrity_key,
            oidc: OidcConfig::from_env(),
            oidc_jwks_cache: oidc_verify::JwksCache::new(),
            relay_signer: None,
            public_enroll: None,
            wireguard_host: Arc::new(bootstrap_alloc::SystemWireGuardHostBackend::default()),
            telemetry: None,
            telemetry_ingest: Arc::default(),
            browser_telemetry: Arc::default(),
            deep_scan: None,
            lookup_addresses: Arc::default(),
            lookup_limits: Arc::default(),
            command_hub: Arc::default(),
        })
    }

    /// Returns the enrollment-only public listener settings, when configured.
    #[must_use]
    pub fn public_enroll(&self) -> Option<&PublicEnrollConfig> {
        self.public_enroll.as_deref()
    }

    /// Installs the enrollment-only public listener settings.
    pub fn set_public_enroll(&mut self, config: Arc<PublicEnrollConfig>) {
        self.public_enroll = Some(config);
    }

    /// Overrides the host `WireGuard` backend for deterministic fencing and recovery tests.
    #[must_use]
    pub fn with_wireguard_host(
        mut self,
        backend: Arc<dyn bootstrap_alloc::WireGuardHostBackend>,
    ) -> Self {
        self.wireguard_host = backend;
        self
    }

    /// Returns the active host `WireGuard` backend.
    #[must_use]
    pub fn wireguard_host(&self) -> &dyn bootstrap_alloc::WireGuardHostBackend {
        self.wireguard_host.as_ref()
    }

    /// Imports legacy mesh nodes and reconciles durable bootstrap peers against the host interface.
    ///
    /// # Errors
    /// Returns an error if store or host interface inspection fails.
    pub async fn reconcile_bootstrap_peers(
        &self,
    ) -> Result<bootstrap_alloc::ReconciliationSummary, String> {
        let Some(config) = self.public_enroll() else {
            return Ok(bootstrap_alloc::ReconciliationSummary::default());
        };
        bootstrap_alloc::reconcile_bootstrap_peers(&self.store, self.wireguard_host(), config).await
    }

    /// Returns the most recently created policy signing key.
    pub async fn active_signing_key(&self) -> Arc<PolicySigningKey> {
        let guard = self.signing_keys.read().await;
        guard
            .last()
            .cloned()
            .unwrap_or_else(generate_ephemeral_signing_key)
    }

    /// Returns the active [`DeviceCa`] used for mTLS device certificates.
    #[must_use]
    pub fn device_ca(&self) -> &DeviceCa {
        &self.device_ca
    }

    /// Returns all active and historical public policy verification keys.
    pub async fn policy_keys(&self) -> Vec<TrustedPolicyKey> {
        let guard = self.signing_keys.read().await;
        guard.iter().map(|k| k.public_key()).collect()
    }

    /// Rotates the active policy signing key while retaining prior public keys for verification.
    pub async fn rotate_signing_key(&self, new_key: PolicySigningKey) {
        let mut guard = self.signing_keys.write().await;
        guard.push(Arc::new(new_key));
    }
}

fn generate_ephemeral_signing_key() -> Arc<PolicySigningKey> {
    tracing::warn!(
        "MDM_POLICY_SIGNING_KEY not configured; generating ephemeral Ed25519 policy signing key"
    );
    #[expect(
        clippy::expect_used,
        reason = "system CSPRNG failure during key generation is unrecoverable"
    )]
    Arc::new(PolicySigningKey::generate("ephemeral-1").expect("generate ephemeral signing key"))
}

fn generate_ephemeral_device_ca() -> Arc<DeviceCa> {
    tracing::warn!("MDM_CA_KEY not configured; generating ephemeral Ed25519 mTLS Device CA");
    #[expect(
        clippy::expect_used,
        reason = "system CSPRNG failure during CA generation is unrecoverable"
    )]
    Arc::new(DeviceCa::generate().expect("generate ephemeral device CA"))
}

/// Builds a pure-Rust `rustls::ServerConfig` requiring client certificates signed by `ca`.
///
/// # Errors
///
/// Returns an error if PEM parsing or `rustls` configuration fails.
pub fn build_mtls_server_config(
    ca: &DeviceCa,
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    build_tls_server_config(ca, server_cert_pem, server_key_pem, true)
}

fn build_tls_server_config(
    ca: &DeviceCa,
    server_cert_pem: &str,
    server_key_pem: &str,
    require_client_cert: bool,
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut roots = RootCertStore::empty();
    let ca_der = CertificateDer::from(ca.ca_cert_der().to_vec());
    roots.add(ca_der)?;

    let verifier = WebPkiClientVerifier::builder(Arc::new(roots));
    let verifier = if require_client_cert {
        verifier.build()?
    } else {
        verifier.allow_unauthenticated().build()?
    };
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(server_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(server_key_pem.as_bytes())?;

    let config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    Ok(config)
}

/// Response wrapper for `GET /api/v1/policy-keys`.
#[derive(Debug, Serialize, Deserialize)]
pub struct PolicyKeysResponse {
    /// Trusted public Ed25519 keys for verifying signed policy bundles.
    pub keys: Vec<TrustedPolicyKey>,
}

/// Response wrapper for `GET /api/v1/devices`.
#[derive(Debug, Serialize, Deserialize)]
pub struct DeviceListResponse {
    /// Registered devices.
    pub devices: Vec<DeviceRecord>,
}

#[derive(Debug, Deserialize)]
struct DevicesQuery {
    #[serde(default)]
    needs_security_patches: bool,
}

#[derive(Debug, Deserialize)]
struct PackagesQuery {
    #[serde(default)]
    security_only: bool,
    search: Option<String>,
}

/// Response wrapper for `GET /api/v1/devices/{id}/tamper-events`.
#[derive(Debug, Serialize, Deserialize)]
pub struct TamperEventsResponse {
    /// Recorded tamper and failed unenrollment events for the device.
    pub events: Vec<TamperEvent>,
}

/// Inventory response with an explicit distinction between a report and a fallback.
#[derive(Debug, Serialize)]
struct ReportedInventory<T> {
    #[serde(flatten)]
    inventory: T,
    inventory_reported: bool,
}

/// Centralized API error serialized as RFC 9457 Problem Details.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// Request validation failed.
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Missing or invalid enrollment token.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Operation denied by policy or invalid/expired unenrollment token.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Requested resource was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Semantic validation failed (RFC 9457 `422 Unprocessable Entity`).
    #[error("unprocessable entity: {0}")]
    Unprocessable(String),

    /// The request conflicts with the current state of the resource (`409`).
    #[error("conflict: {0}")]
    Conflict(String),

    /// A part of the server is not available now, so the client can try again later (`503`).
    #[error("unavailable: {0}")]
    Unavailable(String),

    /// Internal database or serialization error (never leaked verbatim to clients).
    #[error("internal server error")]
    Internal,
    /// The telemetry store is unavailable.
    #[error("telemetry store unavailable")]
    TelemetryUnavailable,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, problem_type, title, detail) = match self {
            Self::BadRequest(msg) => (
                StatusCode::BAD_REQUEST,
                "https://openhatos.org/problems/bad-request",
                "Bad Request",
                msg,
            ),
            Self::Unauthorized(msg) => (
                StatusCode::UNAUTHORIZED,
                "https://openhatos.org/problems/unauthorized",
                "Unauthorized",
                msg,
            ),
            Self::Forbidden(msg) => (
                StatusCode::FORBIDDEN,
                "https://openhatos.org/problems/forbidden",
                "Forbidden",
                msg,
            ),
            Self::NotFound(msg) => (
                StatusCode::NOT_FOUND,
                "https://openhatos.org/problems/not-found",
                "Not Found",
                msg,
            ),
            Self::Unprocessable(msg) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "https://openhatos.org/problems/unprocessable-entity",
                "Unprocessable Entity",
                msg,
            ),
            Self::Conflict(msg) => (
                StatusCode::CONFLICT,
                "https://openhatos.org/problems/conflict",
                "Conflict",
                msg,
            ),
            Self::Unavailable(msg) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "https://openhatos.org/problems/unavailable",
                "Service Unavailable",
                msg,
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "https://openhatos.org/problems/internal",
                "Internal Server Error",
                "An unexpected internal error occurred.".to_owned(),
            ),
            Self::TelemetryUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "https://openhatos.org/problems/telemetry-unavailable",
                "Service Unavailable",
                "Telemetry store is unavailable.".to_owned(),
            ),
        };

        let body = ProblemDetails::new(problem_type, title, status.as_u16(), detail);
        (
            status,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/problem+json"),
            )],
            Json(body),
        )
            .into_response()
    }
}

/// Limits the body of deep scan routes. Submissions hold hashes and metadata, never samples.
fn deep_scan_body_limit() -> axum::extract::DefaultBodyLimit {
    axum::extract::DefaultBodyLimit::max(deep_scan::submissions::BODY_LIMIT_BYTES)
}

/// Builds the Axum [`Router`] with production middleware layers.
#[expect(
    clippy::too_many_lines,
    reason = "Composes device, auth, and admin routers with security middleware"
)]
pub fn build_router(state: AppState, cors_origins: &[String]) -> Router {
    let parsed_origins: Vec<HeaderValue> = cors_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin.trim()).ok())
        .collect();

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(parsed_origins))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            header::HeaderName::from_static("x-enrollment-token"),
            header::HeaderName::from_static("x-csrf-token"),
            header::HeaderName::from_static("x-zorva-tenant-id"),
        ]);

    let device_router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/v1/openapi.json", get(openapi_document))
        .route("/api/v1/ca.pem", get(get_ca_pem))
        .route("/api/v1/policy-keys", get(get_policy_keys))
        .route("/api/v1/enroll/csr", post(enroll_csr))
        .route("/api/v1/enroll/code", post(enrollment::enroll_with_code))
        .route("/api/v1/enroll/preview", post(enrollment::enroll_preview))
        .route(
            "/api/v1/telemetry/metrics",
            post(telemetry::ingest::ingest_metrics),
        )
        .route(
            "/api/v1/telemetry/logs",
            post(telemetry::ingest::ingest_logs),
        )
        .route("/api/v1/mesh/register", post(mesh::register_mesh_node))
        .route("/api/v1/mesh/map/{id}", get(mesh::get_network_map))
        .route("/api/v1/mesh/certs", post(mesh::issue_mesh_cert))
        .route(
            "/api/v1/mesh/relay-ticket/{id}",
            post(mesh::issue_relay_ticket),
        )
        .route("/api/v1/enroll/renew", post(renew_cert))
        .route("/api/v1/devices/{id}/unenroll", post(verify_unenroll))
        .route(
            "/api/v1/devices/{id}/commands/{cmd_id}/ack",
            post(commands::ack_device_command),
        )
        .route(
            "/api/v1/devices/{id}/commands/{cmd_id}/result",
            post(commands::report_command_result),
        )
        .route("/api/v1/sync", post(sync_device))
        .route("/api/v1/reports", post(device_reports::ingest_reports))
        .route(
            "/api/v1/deep-scan/submissions",
            post(deep_scan::submissions::submit_from_device).layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/deep-scan/submissions/{id}/uploaded",
            post(deep_scan::submissions::uploaded_from_device).layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/deep-scan/verdicts/{sha256}",
            get(deep_scan::submissions::verdict_for_device),
        )
        .route(
            "/api/v1/deep-scan/recipients",
            get(deep_scan::services::recipients_for_device),
        )
        .route(
            "/api/v1/analysis/enroll",
            post(deep_scan::services::enroll_analysis_service).layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/analysis/jobs/lease",
            post(deep_scan::jobs::lease_analysis_job),
        )
        .route(
            "/api/v1/analysis/jobs/{id}/extend",
            post(deep_scan::jobs::extend_analysis_job_lease),
        )
        .route(
            "/api/v1/analysis/jobs/{id}/sample-url",
            post(deep_scan::jobs::analysis_job_sample_url),
        )
        .route(
            "/api/v1/analysis/jobs/{id}/artifact-urls",
            post(deep_scan::jobs::analysis_job_artifact_urls).layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/analysis/jobs/{id}/report",
            post(deep_scan::jobs::report_analysis_job).layer(axum::extract::DefaultBodyLimit::max(
                deep_scan::jobs::REPORT_BODY_LIMIT_BYTES,
            )),
        )
        .route(
            "/api/v1/analysis/jobs/{id}/fail",
            post(deep_scan::jobs::fail_analysis_job).layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/analysis/jobs/{id}/reject-sample",
            post(deep_scan::jobs::reject_analysis_job_sample).layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/analysis/status",
            post(deep_scan::jobs::report_analysis_service_status).layer(deep_scan_body_limit()),
        );

    let auth_router = Router::new()
        .route(
            "/api/v1/auth/bootstrap",
            post(admin_auth::complete_bootstrap),
        )
        .route(
            "/api/v1/auth/passkey/login/start",
            post(admin_auth::passkey_login_start),
        )
        .route(
            "/api/v1/auth/passkey/login/finish",
            post(admin_auth::passkey_login_finish),
        )
        .route("/api/v1/auth/oidc/login", get(admin_auth::oidc_login_start))
        .route("/api/v1/auth/oidc/callback", get(admin_auth::oidc_callback));

    let admin_router = Router::new()
        .route("/api/v1/auth/me", get(admin_auth::get_me))
        .route("/api/v1/telemetry/status", get(telemetry_status))
        .route(
            "/api/v1/telemetry/browser",
            post(telemetry::browser::ingest),
        )
        .route(
            "/api/v1/telemetry/browser/settings",
            get(telemetry::browser::get_settings).put(telemetry::browser::update_settings),
        )
        .route(
            "/api/v1/telemetry/browser/events",
            get(telemetry::browser::list_events),
        )
        .route(
            "/api/v1/protection/webhook-dead-letters",
            get(webhook_outbox::list_dead),
        )
        .route(
            "/api/v1/protection/webhook-dead-letters/{id}/retry",
            post(webhook_outbox::retry_dead),
        )
        .route("/api/v1/auth/logout", post(admin_auth::logout))
        .route(
            "/api/v1/auth/passkey/register/start",
            post(admin_auth::passkey_register_start),
        )
        .route(
            "/api/v1/auth/passkey/register/finish",
            post(admin_auth::passkey_register_finish),
        )
        .route(
            "/api/v1/auth/oidc/link/start",
            post(oidc_binding::oidc_link_start),
        )
        .route(
            "/api/v1/auth/oidc/link/pending",
            get(oidc_binding::list_pending_oidc_links),
        )
        .route(
            "/api/v1/auth/oidc/link/challenge",
            post(oidc_binding::oidc_link_challenge),
        )
        .route(
            "/api/v1/auth/oidc/link/confirm",
            post(oidc_binding::oidc_link_confirm),
        )
        .route(
            "/api/v1/auth/oidc/identities",
            get(oidc_binding::list_oidc_identities).delete(oidc_binding::unlink_oidc_identity),
        )
        .route("/api/v1/admin/users", get(admin_auth::list_admin_users))
        .route(
            "/api/v1/admin/users/{id}/role",
            post(admin_auth::update_admin_role),
        )
        .route(
            "/api/v1/admin/users/{id}/oidc-identities",
            post(oidc_binding::admin_bind_oidc_identity),
        )
        .route("/api/v1/admin/audit", get(admin_auth::list_admin_audit))
        .route(
            "/api/v1/admin/audit/verify",
            get(audit_integrity::verify_admin_audit_handler),
        )
        .route(
            "/api/v1/admin/deep-scan/submissions",
            post(deep_scan::submissions::submit_from_admin)
                .layer(deep_scan_body_limit())
                .get(deep_scan::requests::list_submissions),
        )
        .route(
            "/api/v1/admin/deep-scan/requests",
            post(deep_scan::requests::request_sample).layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/admin/deep-scan/status",
            get(deep_scan::policy::deep_scan_status),
        )
        .route(
            "/api/v1/admin/deep-scan/settings",
            get(deep_scan::settings::get_deep_scan_settings)
                .put(deep_scan::settings::put_deep_scan_settings)
                .delete(deep_scan::settings::delete_deep_scan_settings)
                .layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/admin/deep-scan/settings/bucket-rules",
            get(deep_scan::settings::bucket_rules),
        )
        .route(
            "/api/v1/admin/deep-scan/settings/lookups",
            get(deep_scan::lookup_settings::get_lookup_settings)
                .put(deep_scan::lookup_settings::put_lookup_settings)
                .layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/admin/deep-scan/lists",
            get(deep_scan::lists::get_lists),
        )
        .route(
            "/api/v1/admin/deep-scan/lists/{sha256}",
            put(deep_scan::lists::put_list_entry)
                .delete(deep_scan::lists::delete_list_entry)
                .layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/admin/deep-scan/verdicts/{sha256}",
            get(deep_scan::policy::verdict_for_admin)
                .put(deep_scan::lists::put_verdict)
                .layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/admin/deep-scan/submissions/{id}/uploaded",
            post(deep_scan::submissions::uploaded_from_admin),
        )
        .route(
            "/api/v1/admin/deep-scan/recipients",
            get(deep_scan::services::recipients_for_admin),
        )
        .route(
            "/api/v1/admin/deep-scan/services",
            get(deep_scan::services::list_analysis_services),
        )
        .route(
            "/api/v1/admin/deep-scan/jobs",
            get(deep_scan::admin::list_jobs),
        )
        .route(
            "/api/v1/admin/deep-scan/jobs/{id}",
            get(deep_scan::admin::get_job),
        )
        .route(
            "/api/v1/admin/deep-scan/services/codes",
            post(deep_scan::services::create_service_enrollment_code),
        )
        .route(
            "/api/v1/admin/deep-scan/services/{id}/revoke",
            post(deep_scan::services::revoke_analysis_service),
        )
        .route("/api/v1/checks", get(checks_store::list_check_catalog))
        .route(
            "/api/v1/packs",
            get(packs::list_packs).post(packs::create_pack),
        )
        .route(
            "/api/v1/packs/{id}",
            get(packs::get_pack)
                .put(packs::update_pack)
                .delete(packs::delete_pack),
        )
        .route(
            "/api/v1/fleet/compliance",
            get(checks_store::get_fleet_compliance),
        )
        .route("/api/v1/devices", get(list_devices))
        .route("/api/v1/devices/{id}", get(get_device))
        .route(
            "/api/v1/devices/{id}/telemetry/summary",
            get(telemetry::query::metric_summary),
        )
        .route(
            "/api/v1/devices/{id}/telemetry/metrics",
            get(telemetry::query::metric_series),
        )
        .route(
            "/api/v1/devices/{id}/logs/search",
            post(telemetry::log_search::search_logs),
        )
        .route(
            "/api/v1/devices/{id}/telemetry-policy",
            axum::routing::put(telemetry::policy::update),
        )
        .route(
            "/api/v1/devices/{id}/deep-scan-policy",
            axum::routing::put(deep_scan::policy::put_device_policy).layer(deep_scan_body_limit()),
        )
        .route(
            "/api/v1/devices/{id}/protection/events",
            get(protection_events::list_recent),
        )
        .route(
            "/api/v1/protection/events/ocsf",
            get(protection_events::export_ocsf),
        )
        .route(
            "/api/v1/devices/{id}/assignment",
            get(packs::get_device_assignment).put(packs::assign_device_pack),
        )
        .route(
            "/api/v1/devices/{id}/firewall/authorize",
            post(firewall_approval::authorize),
        )
        .route(
            "/api/v1/devices/{id}/assignment/preview",
            post(packs::preview_device_assignment),
        )
        .route(
            "/api/v1/devices/{id}/spec",
            axum::routing::put(packs::update_device_spec),
        )
        .route(
            "/api/v1/devices/{id}/checks",
            get(checks_store::get_device_checks),
        )
        .route(
            "/api/v1/devices/{id}/checks/{check}/history",
            get(checks_store::get_device_check_history),
        )
        .route(
            "/api/v1/devices/{id}/checks/{check}/confirm-enforcement",
            post(packs::confirm_enforcement),
        )
        .route("/api/v1/devices/{id}/packages", get(get_device_packages))
        .route("/api/v1/devices/{id}/flatpaks", get(get_device_flatpaks))
        .route("/api/v1/devices/{id}/firmware", get(get_device_firmware))
        .route(
            "/api/v1/devices/{id}/recovery-keys",
            post(escrow_recovery_key),
        )
        .route(
            "/api/v1/devices/{id}/recovery-keys/{escrow_id}/reveal",
            post(reveal_recovery_key),
        )
        .route(
            "/api/v1/devices/{id}/recovery-keys/audit",
            get(get_recovery_key_audit),
        )
        .route(
            "/api/v1/devices/{id}/unenroll-token",
            post(issue_unenroll_token),
        )
        .route("/api/v1/devices/{id}/revoke", post(revoke_device))
        .route("/api/v1/devices/{id}/tamper-events", get(get_tamper_events))
        .route(
            "/api/v1/devices/{id}/reports",
            get(device_reports::list_history),
        )
        .route(
            "/api/v1/devices/{id}/isolate",
            post(isolation::isolate_device),
        )
        .route(
            "/api/v1/devices/{id}/isolate/release",
            post(isolation::release_isolation),
        )
        .route(
            "/api/v1/devices/{id}/commands",
            post(commands::enqueue_device_command).get(commands::list_device_commands),
        )
        .route(
            "/api/v1/groups",
            get(fleet::list_groups).post(fleet::upsert_group),
        )
        .route(
            "/api/v1/groups/{group_id}",
            axum::routing::delete(fleet::delete_group),
        )
        .route(
            "/api/v1/groups/{group_id}/assignment-preview",
            get(fleet::preview_group_assignment),
        )
        .route(
            "/api/v1/rollouts",
            get(fleet::list_rollouts).post(fleet::create_rollout),
        )
        .route(
            "/api/v1/rollouts/{rollout_id}/advance",
            post(fleet::advance_rollout),
        )
        .route("/api/v1/audit", get(fleet::list_audit_events))
        .route(
            "/api/v1/audit/sinks",
            get(fleet::list_audit_sinks).post(fleet::create_audit_sink),
        )
        .route(
            "/api/v1/exceptions",
            get(exceptions::list_exceptions).post(exceptions::create_exception),
        )
        .route(
            "/api/v1/exceptions/expiring",
            get(exceptions::get_expiring_exceptions),
        )
        .route(
            "/api/v1/exceptions/{exception_id}",
            axum::routing::delete(exceptions::delete_exception),
        )
        .route(
            "/api/v1/alerts/channels",
            get(alerts::list_channels).post(alerts::create_channel),
        )
        .route(
            "/api/v1/alerts/channels/{channel_id}",
            axum::routing::delete(alerts::delete_channel),
        )
        .route(
            "/api/v1/alerts/channels/{channel_id}/test",
            post(alerts::test_channel),
        )
        .route("/api/v1/alerts/deliveries", get(alerts::list_deliveries))
        .route(
            "/api/v1/reports/compliance",
            get(reports::export_compliance_report),
        )
        .route(
            "/api/v1/reports/questionnaire",
            get(reports::get_insurance_questionnaire),
        )
        .route(
            "/api/v1/enrollment-codes",
            get(enrollment::list_enrollment_codes).post(enrollment::create_enrollment_code),
        )
        .route(
            "/api/v1/enrollment-codes/{code_id}",
            axum::routing::delete(enrollment::revoke_enrollment_code),
        )
        .route("/api/v1/mesh/nodes", get(mesh::list_mesh_nodes))
        .route(
            "/api/v1/mesh/nodes/{id}/approve-routes",
            post(mesh::approve_mesh_subnets),
        )
        .route(
            "/api/v1/mesh/resources",
            get(mesh::list_resources).post(mesh::upsert_resource),
        )
        .route(
            "/api/v1/mesh/resources/{id}",
            axum::routing::delete(mesh::delete_resource),
        )
        .route(
            "/api/v1/mesh/grants",
            get(mesh::list_grants).post(mesh::upsert_grant),
        )
        .route(
            "/api/v1/mesh/grants/{id}",
            axum::routing::delete(mesh::delete_grant),
        )
        .route("/api/v1/mesh/certs", get(mesh::list_mesh_certs))
        .route(
            "/api/v1/tenants",
            get(tenancy::list_operator_tenants).post(tenancy::create_tenant),
        )
        .route(
            "/api/v1/tenants/select",
            post(tenancy::select_session_tenant),
        )
        .route(
            "/api/v1/tenants/{id}/members",
            post(tenancy::upsert_tenant_member),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            admin_auth::require_admin_session,
        ));

    let timed_router = Router::new()
        .merge(device_router)
        .merge(auth_router)
        .merge(admin_router)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(RequestBodyLimitLayer::new(16 * 1024 * 1024))
        .layer(CompressionLayer::new());

    // Long-lived mTLS command stream stays outside the 30s request timeout and
    // response compression layers so frames flush immediately without buffering.
    let stream_router = Router::new().route(
        "/api/v1/devices/{id}/commands/stream",
        get(commands::stream_device_commands),
    );

    Router::new()
        .merge(timed_router)
        .merge(stream_router)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Returns the `wg set` arguments that add one enrollment peer.
#[must_use]
pub fn wireguard_peer_args(interface: &str, public_key: &str, address: &str) -> Vec<String> {
    vec![
        "set".to_owned(),
        interface.to_owned(),
        "peer".to_owned(),
        public_key.to_owned(),
        "allowed-ips".to_owned(),
        address.to_owned(),
    ]
}

/// Adds the enrollment peer to the configured server interface.
///
/// Runs before the enrollment code is consumed, so a failure leaves the code
/// usable for a retry.
///
/// # Errors
///
/// Returns an error when the interface is configured but `wg` fails.
#[cfg(test)]
pub(crate) async fn provision_peer(
    config: &PublicEnrollConfig,
    public_key: &str,
    address: &str,
) -> Result<(), String> {
    let Some(interface) = &config.wireguard_interface else {
        return Ok(());
    };
    let args = wireguard_peer_args(interface, public_key, address);
    run_peer_command(
        tokio::process::Command::new("wg").args(&args),
        Duration::from_secs(10),
    )
    .await
}

// The result of a timed-out host operation is unknown even after the child exits.
async fn run_peer_command(
    command: &mut tokio::process::Command,
    limit: Duration,
) -> Result<(), String> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt as _;
    const MAX_STDERR: u64 = 4096;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| format!("could not start peer command: {error}"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "peer command stderr unavailable".to_owned())?;
    let mut output = Vec::new();
    let completed = tokio::time::timeout(limit, async {
        let (status, read) = tokio::join!(child.wait(), async {
            let mut limited = stderr.take(MAX_STDERR + 1);
            limited.read_to_end(&mut output).await
        });
        let status = status.map_err(|error| format!("could not wait for peer command: {error}"))?;
        read.map_err(|error| format!("could not read peer command error: {error}"))?;
        if output.len() > 4096 {
            return Err(
                "peer command error output exceeded its limit; peer state is unknown".to_owned(),
            );
        }
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "peer command failed ({status}): {}",
                String::from_utf8_lossy(&output).trim()
            ))
        }
    })
    .await;
    if let Ok(result) = completed {
        result
    } else {
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        Err("peer command timed out; peer state is unknown".to_owned())
    }
}

/// Returns the `wg set` arguments that remove one enrollment peer.
#[must_use]
pub fn wireguard_peer_remove_args(interface: &str, public_key: &str) -> Vec<String> {
    vec![
        "set".to_owned(),
        interface.to_owned(),
        "peer".to_owned(),
        public_key.to_owned(),
        "remove".to_owned(),
    ]
}

/// Removes a provisioned enrollment peer after a failed commit.
///
/// # Errors
///
/// Returns an error when the interface is configured but `wg` fails.
#[cfg(test)]
pub(crate) async fn deprovision_peer(
    config: &PublicEnrollConfig,
    public_key: &str,
) -> Result<(), String> {
    let Some(interface) = &config.wireguard_interface else {
        return Ok(());
    };
    let args = wireguard_peer_remove_args(interface, public_key);
    run_peer_command(
        tokio::process::Command::new("wg").args(&args),
        Duration::from_secs(10),
    )
    .await
}

/// Builds the enrollment-only router served on the public listener.
///
/// The router exposes only the routes an unenrolled device needs: health,
/// CA certificate, policy keys, and the CA-pinned CSR enrollment endpoint. Sync,
/// device, and administrator routes are not present.
pub fn build_public_enroll_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v1/ca.pem", get(get_ca_pem))
        .route("/api/v1/policy-keys", get(get_policy_keys))
        .route("/api/v1/enroll/csr", post(enrollment::public_enroll_csr))
        .route(
            "/api/v1/enroll/recovery/challenge",
            post(bootstrap_alloc::public_recovery_challenge),
        )
        .route(
            "/api/v1/enroll/recovery/complete",
            post(bootstrap_alloc::public_recovery_complete),
        )
        .route("/api/v1/enroll/preview", post(enrollment::enroll_preview))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[cfg(test)]
mod console_tests;

fn with_console(mut app: Router, directory: &std::path::Path) -> Router {
    use tower_http::services::{ServeDir, ServeFile};

    for (route, file) in [
        ("/", "index.html"),
        ("/login", "login/index.html"),
        ("/setup", "setup/index.html"),
        ("/fleet", "fleet/index.html"),
        ("/mesh", "mesh/index.html"),
        ("/settings", "settings/index.html"),
        ("/windows", "windows/index.html"),
        ("/deep-scan", "deep-scan/index.html"),
        ("/deep-scan/lists", "deep-scan/lists/index.html"),
        ("/deep-scan/{id}", "200.html"),
        ("/devices/{id}", "200.html"),
    ] {
        let page = ServeFile::new(directory.join(file));
        app = app.route_service(route, page.clone());
        if route != "/" {
            app = app.route_service(&format!("{route}/"), page);
        }
    }
    app.nest_service("/_nuxt", ServeDir::new(directory.join("_nuxt")))
}

/// Starts the HTTP server with graceful shutdown on `SIGINT` / `SIGTERM`.
///
/// # Errors
///
/// Returns an error if database connection/migration or socket binding fails.
#[expect(
    clippy::too_many_lines,
    reason = "Configures the API and optional public enrollment listeners"
)]
pub async fn serve(config: ApiConfig) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(public) = &config.public_enroll {
        public.validate().map_err(std::io::Error::other)?;
    }
    let mut state = if let Some(ref db_url) = config.database_url {
        tracing::info!("connecting to PostgreSQL database");
        AppState::connect_postgres(
            db_url,
            config.enrollment_token.clone(),
            config.policy_signing_key.clone(),
            config.device_ca.clone(),
        )
        .await?
    } else {
        tracing::warn!("DATABASE_URL not set; running with in-memory store");
        let signing_key = config
            .policy_signing_key
            .clone()
            .unwrap_or_else(generate_ephemeral_signing_key);
        let device_ca = config
            .device_ca
            .clone()
            .unwrap_or_else(generate_ephemeral_device_ca);
        AppState::in_memory_with_keys(config.enrollment_token.clone(), signing_key, device_ca)
    };

    state.relay_signer = config.relay_signer.clone();
    state.deep_scan = config.deep_scan.clone().map(Arc::new);
    state.telemetry = telemetry::o2::O2Config::from_env()
        .map_err(std::io::Error::other)?
        .map(telemetry::o2::O2Client::new)
        .transpose()?
        .map(Arc::new);
    if let Some(public) = &config.public_enroll {
        state.set_public_enroll(Arc::new(public.clone()));
        match state.reconcile_bootstrap_peers().await {
            Ok(summary) => tracing::info!(
                imported = summary.imported,
                verified_active = summary.verified_active,
                released = summary.released,
                conflicts = summary.conflicts,
                deferred = summary.deferred,
                "reconciled durable bootstrap peer assignments on startup"
            ),
            Err(error) => tracing::warn!(
                %error,
                "startup bootstrap peer reconciliation failed; assignments remain preserved"
            ),
        }
    }

    let tls_config = if let Some(files) = &config.tls_files {
        let cert = std::fs::read_to_string(&files.certificate)?;
        let key = std::fs::read_to_string(&files.private_key)?;
        Some(
            build_tls_server_config(&state.device_ca, &cert, &key, false)
                .map_err(|err| std::io::Error::other(err.to_string()))?,
        )
    } else {
        None
    };
    let _ = ensure_bootstrap_token(&state).await?;
    if let Some(public) = state.public_enroll() {
        let files = config.tls_files.as_ref().ok_or_else(|| {
            std::io::Error::other(
                "ZORVA_PUBLIC_ENROLL_BIND needs ZORVA_TLS_CERT_PATH and ZORVA_TLS_KEY_PATH",
            )
        })?;
        let (certificate, private_key) = public.tls_files.as_ref().map_or_else(
            || (files.certificate.clone(), files.private_key.clone()),
            |tls| (tls.certificate.clone(), tls.private_key.clone()),
        );
        let cert = std::fs::read_to_string(&certificate)?;
        let key = std::fs::read_to_string(&private_key)?;
        let public_tls = build_tls_server_config(&state.device_ca, &cert, &key, false)
            .map_err(|err| std::io::Error::other(err.to_string()))?;
        let public_state = state.clone();
        let public_bind = public.bind_addr;
        let public_app = build_public_enroll_router(public_state);
        let public_listener = tokio::net::TcpListener::bind(public_bind).await?;
        tracing::info!(bind_addr = %public_bind, "starting enrollment-only public listener");
        tokio::spawn(async move {
            let listener = tls::TlsListener::new(public_listener, public_tls);
            if let Err(err) = axum::serve(
                listener,
                public_app.into_make_service_with_connect_info::<tls::TlsPeer>(),
            )
            .await
            {
                tracing::error!(%err, "public enrollment listener stopped");
            }
        });
    }
    if let Some(webhook) = webhooks::config() {
        webhook_outbox::start(state.store.clone(), webhook);
    }
    alert_digest::start(state.store.clone(), state.escrow_master_key);
    alert_schedule::start(state.store.clone(), state.escrow_master_key);
    let mut app = build_router(state, &config.cors_origins);
    if let Some(directory) = &config.console_dir {
        app = with_console(app, directory);
    }
    tracing::info!(bind_addr = %config.bind_addr, "starting zorva-server");
    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    if let Some(tls_config) = tls_config {
        let listener = tls::TlsListener::new(listener, tls_config);
        let server = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<tls::TlsPeer>(),
        )
        .with_graceful_shutdown(shutdown_signal());
        shutdown::with_limit(server.into_future(), shutdown_signal(), shutdown::LIMIT).await?;
    } else {
        let server = axum::serve(listener, app).with_graceful_shutdown(shutdown_signal());
        shutdown::with_limit(server.into_future(), shutdown_signal(), shutdown::LIMIT).await?;
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/healthz",
    responses((status = 200, description = "The server accepts requests"))
)]
async fn healthz() -> &'static str {
    "ok"
}

#[derive(Serialize, utoipa::ToSchema)]
struct TelemetryStoreStatus {
    configured: bool,
    reachable: bool,
    retention_days: Option<u32>,
}

#[utoipa::path(
    get, path = "/api/v1/telemetry/status", security(("admin_session" = [])),
    responses((status = 200, description = "Telemetry store availability", body = TelemetryStoreStatus),
              (status = 401, description = "Admin session required"))
)]
async fn telemetry_status(State(state): State<AppState>) -> Json<TelemetryStoreStatus> {
    let Some(client) = &state.telemetry else {
        return Json(TelemetryStoreStatus {
            configured: false,
            reachable: false,
            retention_days: None,
        });
    };
    Json(TelemetryStoreStatus {
        configured: true,
        reachable: client.healthy().await,
        retention_days: Some(client.retention_days()),
    })
}

/// `OpenAPI` document for the annotated routes.
#[derive(utoipa::OpenApi)]
#[openapi(paths(
    healthz,
    openapi_document,
    admin_auth::get_me,
    telemetry_status,
    telemetry::ingest::ingest_metrics,
    telemetry::ingest::ingest_logs,
    telemetry::query::metric_summary,
    telemetry::query::metric_series,
    telemetry::log_search::search_logs,
    telemetry::policy::update,
    telemetry::browser::get_settings,
    telemetry::browser::update_settings,
    telemetry::browser::ingest,
    telemetry::browser::list_events,
    admin_auth::logout,
    admin_auth::list_admin_users,
    admin_auth::update_admin_role,
    admin_auth::list_admin_audit,
    admin_auth::complete_bootstrap,
    admin_auth::passkey_login_start,
    admin_auth::passkey_login_finish,
    admin_auth::passkey_register_start,
    admin_auth::passkey_register_finish,
    admin_auth::oidc_login_start,
    admin_auth::oidc_callback,
    commands::enqueue_device_command,
    commands::list_device_commands,
    commands::report_command_result,
    escrow_recovery_key,
    reveal_recovery_key,
    get_recovery_key_audit,
    issue_unenroll_token,
    verify_unenroll,
    get_tamper_events,
    device_reports::ingest_reports,
    device_reports::list_history,
    deep_scan::submissions::submit_from_device,
    deep_scan::submissions::uploaded_from_device,
    deep_scan::submissions::verdict_for_device,
    deep_scan::submissions::submit_from_admin,
    deep_scan::submissions::uploaded_from_admin,
    deep_scan::services::create_service_enrollment_code,
    deep_scan::services::enroll_analysis_service,
    deep_scan::services::list_analysis_services,
    deep_scan::services::revoke_analysis_service,
    deep_scan::services::recipients_for_device,
    deep_scan::services::recipients_for_admin,
    deep_scan::jobs::lease_analysis_job,
    deep_scan::jobs::extend_analysis_job_lease,
    deep_scan::jobs::analysis_job_sample_url,
    deep_scan::jobs::analysis_job_artifact_urls,
    deep_scan::jobs::report_analysis_job,
    deep_scan::jobs::fail_analysis_job,
    deep_scan::jobs::reject_analysis_job_sample,
    deep_scan::jobs::report_analysis_service_status,
    deep_scan::policy::deep_scan_status,
    deep_scan::policy::verdict_for_admin,
    deep_scan::policy::put_device_policy,
    deep_scan::settings::get_deep_scan_settings,
    deep_scan::settings::put_deep_scan_settings,
    deep_scan::settings::delete_deep_scan_settings,
    deep_scan::settings::bucket_rules,
    deep_scan::lookup_settings::get_lookup_settings,
    deep_scan::lookup_settings::put_lookup_settings,
    deep_scan::requests::list_submissions,
    deep_scan::requests::request_sample,
    deep_scan::lists::get_lists,
    deep_scan::lists::put_list_entry,
    deep_scan::lists::delete_list_entry,
    deep_scan::lists::put_verdict,
    deep_scan::admin::list_jobs,
    deep_scan::admin::get_job,
    revoke_device,
    readyz,
    get_ca_pem,
    get_policy_keys,
    enroll_csr,
    enrollment::enroll_with_code,
    enrollment::enroll_preview,
    mesh::list_resources,
    mesh::list_mesh_nodes,
    mesh::approve_mesh_subnets,
    mesh::register_mesh_node,
    mesh::get_network_map,
    mesh::issue_relay_ticket,
    mesh::issue_mesh_cert,
    mesh::list_mesh_certs,
    mesh::upsert_resource,
    mesh::delete_resource,
    mesh::list_grants,
    mesh::upsert_grant,
    mesh::delete_grant,
    isolation::isolate_device,
    isolation::release_isolation,
    renew_cert,
    sync_device,
    list_devices,
    get_device,
    get_device_packages,
    get_device_flatpaks,
    get_device_firmware,
    fleet::list_groups,
    fleet::upsert_group,
    fleet::delete_group,
    fleet::preview_group_assignment,
    fleet::list_rollouts,
    fleet::create_rollout,
    fleet::advance_rollout,
    fleet::list_audit_events,
    fleet::list_audit_sinks,
    fleet::create_audit_sink,
    protection_events::export_ocsf,
    protection_events::list_recent,
    enrollment::list_enrollment_codes,
    enrollment::create_enrollment_code,
    enrollment::revoke_enrollment_code,
    webhook_outbox::list_dead,
    webhook_outbox::retry_dead,
    reports::export_compliance_report,
    reports::get_insurance_questionnaire,
    exceptions::list_exceptions,
    exceptions::create_exception,
    exceptions::delete_exception,
    exceptions::get_expiring_exceptions,
    packs::list_packs,
    packs::get_pack,
    packs::create_pack,
    packs::update_pack,
    packs::delete_pack,
    packs::get_device_assignment,
    packs::assign_device_pack,
    packs::preview_device_assignment,
    firewall_approval::authorize,
    packs::update_device_spec,
    packs::confirm_enforcement,
    alerts::list_deliveries,
    alerts::list_channels,
    alerts::create_channel,
    alerts::delete_channel,
    alerts::test_channel,
    checks_store::list_check_catalog,
    checks_store::get_device_checks,
    checks_store::get_device_check_history,
    checks_store::get_fleet_compliance
), modifiers(&AdminSessionSecurity))]
struct ApiDoc;

struct AdminSessionSecurity;

impl utoipa::Modify for AdminSessionSecurity {
    fn modify(&self, document: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityScheme};
        document
            .components
            .get_or_insert_with(Default::default)
            .add_security_scheme(
                "admin_session",
                SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(
                    admin_auth::SESSION_COOKIE_NAME,
                ))),
            );
        document
            .components
            .as_mut()
            .expect("components were initialized")
            .add_security_scheme(
                "analysis_service_certificate",
                SecurityScheme::MutualTls {
                    description: Some(
                        "The client certificate that the server issued to an enrolled sample analysis service"
                            .to_owned(),
                    ),
                    extensions: None,
                },
            );
        document
            .components
            .as_mut()
            .expect("components were initialized")
            .add_security_scheme(
                "device_certificate",
                SecurityScheme::MutualTls {
                    description: Some("The device's current, active client certificate".to_owned()),
                    extensions: None,
                },
            );
    }
}

#[utoipa::path(get, path = "/api/v1/openapi.json",
    responses((status = 200, description = "Generated OpenAPI document", content_type = "application/json")))]
async fn openapi_document() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

/// Checks whether the server can access its device store.
#[utoipa::path(
    get,
    path = "/readyz",
    responses(
        (status = 200, description = "The device store is ready", body = String, content_type = "text/plain"),
        (status = 500, description = "The device store is unavailable", content_type = "application/problem+json")
    )
)]
async fn readyz(State(state): State<AppState>) -> Result<&'static str, ApiError> {
    match &state.store {
        DeviceStore::Postgres(pool) => {
            sqlx::query("SELECT 1").execute(pool).await.map_err(|err| {
                tracing::error!(%err, "readiness probe failed against PostgreSQL");
                ApiError::Internal
            })?;
            Ok("ready")
        }
        DeviceStore::Memory(map) => {
            let _guard = map.read().await;
            Ok("ready")
        }
    }
}

/// Returns the device certificate authority certificate in PEM format.
#[utoipa::path(
    get,
    path = "/api/v1/ca.pem",
    responses((status = 200, description = "Device CA certificate", body = String, content_type = "application/x-pem-file"))
)]
async fn get_ca_pem(State(state): State<AppState>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-pem-file"),
        )],
        state.device_ca.ca_cert_pem().to_owned(),
    )
}

/// Returns the public keys used to verify signed policy bundles.
#[utoipa::path(
    get, path = "/api/v1/policy-keys",
    responses((status = 200, description = "Trusted policy verification keys", body = api_schema::PolicyKeysSchema))
)]
async fn get_policy_keys(State(state): State<AppState>) -> Json<PolicyKeysResponse> {
    Json(PolicyKeysResponse {
        keys: state.policy_keys().await,
    })
}

/// Lists devices, optionally limiting results to those with pending security patches.
#[utoipa::path(
    get, path = "/api/v1/devices", security(("admin_session" = [])),
    params(("needs_security_patches" = Option<bool>, Query, description = "Only include devices reporting pending security updates")),
    responses(
        (status = 200, description = "Registered devices", body = api_schema::DeviceListResponseSchema),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 500, description = "Device store failure")
    )
)]
async fn list_devices(
    State(state): State<AppState>,
    Extension(tenant): Extension<tenancy::TenantContext>,
    Query(query): Query<DevicesQuery>,
) -> Result<Json<DeviceListResponse>, ApiError> {
    let mut devices = raw_devices_for_tenant(&state.store, tenant.tenant_id).await?;
    if query.needs_security_patches {
        devices.retain(|d| d.status.package_summary.security_updates_count > 0);
    }
    project_check_freshness_for_many(&state.store, &mut devices).await?;
    let (report, _) =
        checks_store::build_compliance_report_input_for_records(&state, devices.clone()).await?;
    let scores: std::collections::HashMap<_, _> = report
        .devices
        .into_iter()
        .map(|row| (row.device_id, row))
        .collect();
    for device in &mut devices {
        if let Some(row) = scores.get(&device.id)
            && device.status.check_results_complete == Some(true)
            && device.status.check_results == row.check_results
        {
            device.status.state = row.state;
            device.status.compliant = row.state == zorva_core::DeviceState::Compliant;
        } else {
            device.status.state = zorva_core::DeviceState::Stale;
            device.status.compliant = false;
        }
    }

    // Surface devices with unapplied security patches at the top, ordered by severity & count.
    devices.sort_by(|a, b| {
        b.status
            .package_summary
            .highest_severity
            .cmp(&a.status.package_summary.highest_severity)
            .then_with(|| {
                b.status
                    .package_summary
                    .security_updates_count
                    .cmp(&a.status.package_summary.security_updates_count)
            })
            .then_with(|| a.hostname.cmp(&b.hostname))
    });

    Ok(Json(DeviceListResponse { devices }))
}

pub(crate) async fn raw_devices_for_tenant(
    store: &DeviceStore,
    tenant_id: Uuid,
) -> Result<Vec<DeviceRecord>, ApiError> {
    Ok(match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT id, hostname, platform, form_factor, enrollment, spec, status FROM devices WHERE tenant_id = $1",
            )
            .bind(tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to list tenant devices from PostgreSQL");
                ApiError::Internal
            })?;
            rows.into_iter()
                .map(|row| row_to_device_record(&row))
                .collect::<Result<Vec<_>, _>>()?
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .devices
                .iter()
                .filter(|(id, _)| guard.tenancy.device_tenant(**id) == tenant_id)
                .map(|(_, stored)| stored.record.clone())
                .collect()
        }
    })
}

pub(crate) async fn raw_devices(store: &DeviceStore) -> Result<Vec<DeviceRecord>, ApiError> {
    Ok(match store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT id, hostname, platform, form_factor, enrollment, spec, status FROM devices",
            )
            .fetch_all(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to list devices from PostgreSQL");
                ApiError::Internal
            })?;

            rows.into_iter()
                .map(|row| row_to_device_record(&row))
                .collect::<Result<Vec<_>, _>>()?
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard.devices.values().map(|s| s.record.clone()).collect()
        }
    })
}

/// Returns a registered device and its desired and observed state.
#[utoipa::path(
    get, path = "/api/v1/devices/{id}", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID")),
    responses(
        (status = 200, description = "Registered device", body = api_schema::DeviceRecordSchema),
        (status = 400, description = "Invalid device UUID"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Device store failure")
    )
)]
async fn get_device(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<DeviceRecord>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let mut record = raw_device(&state.store, device_id).await?;
    project_check_freshness(&state.store, &mut record).await?;
    let Json(checks) = checks_store::get_device_checks(State(state), Path(id)).await?;
    if record.status.check_results_complete == Some(true)
        && record.status.check_results == checks.results
    {
        record.status.state = checks.state;
        record.status.compliant = checks.state == zorva_core::DeviceState::Compliant;
    } else {
        record.status.state = zorva_core::DeviceState::Stale;
        record.status.compliant = false;
    }
    Ok(Json(record))
}

pub(crate) async fn raw_device(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<DeviceRecord, ApiError> {
    Ok(match store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT id, hostname, platform, form_factor, enrollment, spec, status FROM devices WHERE id = $1",
            )
            .bind(device_id.as_uuid())
            .fetch_optional(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to fetch device from PostgreSQL");
                ApiError::Internal
            })?;

            match row {
                Some(r) => row_to_device_record(&r)?,
                None => return Err(ApiError::NotFound(format!("device {device_id} not found"))),
            }
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .devices
                .get(&device_id)
                .map(|s| s.record.clone())
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?
        }
    })
}

/// A complete snapshot contains exactly one result for each enabled check,
/// with the mode that was assigned. Disabled checks produce no result.
pub(crate) fn check_results_match_policy(
    checks: &[zorva_core::ResolvedCheck],
    results: &[zorva_core::CheckResult],
) -> bool {
    let mut expected = std::collections::BTreeMap::new();
    for check in checks {
        if check.mode != zorva_core::CheckMode::Off
            && expected.insert(&check.check_id, check.mode).is_some()
        {
            return false;
        }
    }
    if expected.len() != results.len() {
        return false;
    }
    for result in results {
        if expected.remove(&result.check_id) != Some(result.mode) {
            return false;
        }
    }
    expected.is_empty()
}

pub(crate) async fn project_check_freshness(
    store: &DeviceStore,
    record: &mut DeviceRecord,
) -> Result<(), ApiError> {
    if record.status.check_results_complete != Some(true) {
        record.status.check_results_complete = Some(false);
        record.status.state = zorva_core::DeviceState::Stale;
        record.status.compliant = false;
        return Ok(());
    }
    let Some(observed) = record.status.check_policy_fingerprint.as_deref() else {
        record.status.check_results_complete = Some(false);
        record.status.state = zorva_core::DeviceState::Stale;
        record.status.compliant = false;
        return Ok(());
    };
    let desired = match fleet::effective_policy_without_exceptions(store, record.id, &record.spec)
        .await
    {
        Ok(desired) => desired,
        Err(error) => {
            tracing::warn!(device = %record.id, ?error, "could not verify check policy freshness");
            record.status.check_results_complete = Some(false);
            record.status.state = zorva_core::DeviceState::Stale;
            record.status.compliant = false;
            return Ok(());
        }
    };
    let expected =
        zorva_core::check_policy_fingerprint(&desired.checks).map_err(|_| ApiError::Internal)?;
    if observed != expected
        || !check_results_match_policy(&desired.checks, &record.status.check_results)
    {
        record.status.check_results_complete = Some(false);
        record.status.state = zorva_core::DeviceState::Stale;
        record.status.compliant = false;
    }
    project_device_last_seen(&mut record.status, Utc::now());
    Ok(())
}

fn project_device_last_seen(status: &mut DeviceStatus, now: chrono::DateTime<Utc>) {
    if now - status.last_seen > chrono::Duration::days(checks_store::DEFAULT_STALE_DEVICE_DAYS) {
        status.state = zorva_core::DeviceState::Stale;
        status.compliant = false;
    }
}

/// Checks ungrouped devices in one batch and resolves group policy only where needed.
pub(crate) async fn project_check_freshness_for_many(
    store: &DeviceStore,
    records: &mut [DeviceRecord],
) -> Result<(), ApiError> {
    let grouped: std::collections::HashSet<DeviceId> = match store {
        DeviceStore::Memory(mem) => mem
            .read()
            .await
            .fleet
            .groups
            .values()
            .flat_map(|group| group.device_ids.iter().copied())
            .collect(),
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar::<_, Uuid>("SELECT DISTINCT device_id FROM device_group_members")
                .fetch_all(pool)
                .await
                .map_err(|_| ApiError::Internal)?
                .into_iter()
                .map(DeviceId::from_uuid)
                .collect()
        }
    };
    for record in records {
        if grouped.contains(&record.id) {
            project_check_freshness(store, record).await?;
            continue;
        }
        let expected = zorva_core::check_policy_fingerprint(&record.spec.checks)
            .map_err(|_| ApiError::Internal)?;
        if record.status.check_results_complete != Some(true)
            || record.status.check_policy_fingerprint.as_deref() != Some(expected.as_str())
            || !check_results_match_policy(&record.spec.checks, &record.status.check_results)
        {
            record.status.check_results_complete = Some(false);
            record.status.state = zorva_core::DeviceState::Stale;
            record.status.compliant = false;
        }
        project_device_last_seen(&mut record.status, Utc::now());
    }
    Ok(())
}

/// Returns package inventory, with optional security and search filters.
#[utoipa::path(
    get, path = "/api/v1/devices/{id}/packages", security(("admin_session" = [])),
    params(
        ("id" = String, Path, description = "Device UUID"),
        ("security_only" = Option<bool>, Query, description = "Omit installed packages and retain only updates with an advisory ID"),
        ("search" = Option<String>, Query, description = "Case-insensitive package, advisory, or CVE substring")
    ),
    responses(
        (status = 200, description = "Inventory; if none was reported, an empty fallback uses the current time and unknown query status", body = api_schema::ReportedPackageInventorySchema),
        (status = 400, description = "Invalid device UUID or query"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Device store failure")
    )
)]
async fn get_device_packages(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<PackagesQuery>,
) -> Result<Json<ReportedInventory<PackageInventory>>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let packages_opt = match &state.store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query("SELECT packages FROM devices WHERE id = $1")
                .bind(device_id.as_uuid())
                .fetch_optional(pool)
                .await
                .map_err(|err| {
                    tracing::error!(%err, "failed to fetch packages from PostgreSQL");
                    ApiError::Internal
                })?;

            let Some(row) = row else {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            };

            let raw: Option<sqlx::types::Json<PackageInventory>> =
                row.try_get("packages").map_err(|err| {
                    tracing::error!(%err, "failed to decode packages JSONB");
                    ApiError::Internal
                })?;
            raw.map(|j| j.0)
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let stored = guard
                .devices
                .get(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            stored.packages.clone()
        }
    };

    let inventory_reported = packages_opt.is_some();
    let mut inv = packages_opt.unwrap_or_else(|| PackageInventory {
        collected_at: Utc::now(),
        summary: zorva_core::PackageSummary::default(),
        installed: Vec::new(),
        updates: Vec::new(),
        security_advisories: Vec::new(),
    });

    if query.security_only {
        inv.installed.clear();
        inv.updates.retain(|u| u.advisory_id.is_some());
    }

    if let Some(ref needle) = query.search {
        let lower = needle.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            inv.installed
                .retain(|p| p.name.to_ascii_lowercase().contains(&lower));
            inv.updates
                .retain(|u| u.name.to_ascii_lowercase().contains(&lower));
            inv.security_advisories.retain(|a| {
                a.id.to_ascii_lowercase().contains(&lower)
                    || a.title.to_ascii_lowercase().contains(&lower)
                    || a.cves
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(&lower))
                    || a.packages
                        .iter()
                        .any(|p| p.to_ascii_lowercase().contains(&lower))
            });
        }
    }

    Ok(Json(ReportedInventory {
        inventory: inv,
        inventory_reported,
    }))
}

/// Returns the last reported Flatpak inventory.
#[utoipa::path(
    get, path = "/api/v1/devices/{id}/flatpaks", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID")),
    responses(
        (status = 200, description = "Inventory; if none was reported, an empty fallback uses the current time and sets collection flags to false", body = api_schema::ReportedFlatpakInventorySchema),
        (status = 400, description = "Invalid device UUID"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Device store failure")
    )
)]
async fn get_device_flatpaks(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ReportedInventory<FlatpakInventory>>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let flatpak_opt = match &state.store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query("SELECT flatpak FROM devices WHERE id = $1")
                .bind(device_id.as_uuid())
                .fetch_optional(pool)
                .await
                .map_err(|err| {
                    tracing::error!(%err, "failed to fetch flatpak inventory from PostgreSQL");
                    ApiError::Internal
                })?;

            let Some(row) = row else {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            };

            let raw: Option<sqlx::types::Json<FlatpakInventory>> =
                row.try_get("flatpak").map_err(|err| {
                    tracing::error!(%err, "failed to decode flatpak JSONB");
                    ApiError::Internal
                })?;
            raw.map(|j| j.0)
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let stored = guard
                .devices
                .get(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            stored.flatpak.clone()
        }
    };

    let inventory_reported = flatpak_opt.is_some();
    Ok(Json(ReportedInventory {
        inventory: flatpak_opt.unwrap_or_else(|| {
            let mut inventory =
                FlatpakInventory::from_parts(Utc::now(), Vec::new(), Vec::new(), Vec::new());
            inventory.apps_collected = false;
            inventory.remotes_collected = Some(false);
            inventory.updates_collected = Some(false);
            inventory
        }),
        inventory_reported,
    }))
}

/// Returns the last reported firmware inventory.
#[utoipa::path(
    get, path = "/api/v1/devices/{id}/firmware", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID")),
    responses(
        (status = 200, description = "Inventory; if none was reported, an empty fallback uses the current time and does not establish that the scan succeeded", body = api_schema::ReportedFirmwareInventorySchema),
        (status = 400, description = "Invalid device UUID"),
        (status = 401, description = "Missing administrator session"),
        (status = 403, description = "Insufficient role"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Device store failure")
    )
)]
async fn get_device_firmware(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<ReportedInventory<FirmwareInventory>>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let firmware_opt = match &state.store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query("SELECT firmware FROM devices WHERE id = $1")
                .bind(device_id.as_uuid())
                .fetch_optional(pool)
                .await
                .map_err(|err| {
                    tracing::error!(%err, "failed to fetch firmware inventory from PostgreSQL");
                    ApiError::Internal
                })?;

            let Some(row) = row else {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            };

            let raw: Option<sqlx::types::Json<FirmwareInventory>> =
                row.try_get("firmware").map_err(|err| {
                    tracing::error!(%err, "failed to decode firmware JSONB");
                    ApiError::Internal
                })?;
            raw.map(|j| j.0)
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let stored = guard
                .devices
                .get(&device_id)
                .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
            stored.firmware.clone()
        }
    };

    let inventory_reported = firmware_opt.is_some();
    Ok(Json(ReportedInventory {
        inventory: firmware_opt
            .unwrap_or_else(|| FirmwareInventory::from_parts(Utc::now(), None, Vec::new())),
        inventory_reported,
    }))
}

fn load_escrow_master_key() -> [u8; 32] {
    std::env::var("MDM_ESCROW_MASTER_KEY")
        .ok()
        .and_then(|raw| backup::parse_master_key(&raw))
        .unwrap_or_else(generate_escrow_master_key)
}

fn backend_as_str(backend: EncryptionBackend) -> &'static str {
    match backend {
        EncryptionBackend::Luks2 => "luks2",
        EncryptionBackend::Stratis => "stratis",
        EncryptionBackend::Unencrypted => "unencrypted",
        EncryptionBackend::Unknown => "unknown",
    }
}

#[utoipa::path(post, path = "/api/v1/devices/{id}/recovery-keys", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = api_schema::EscrowRecoveryKeyRequestSchema,
    responses((status = 201, description = "Recovery key escrowed", body = api_schema::EscrowRecoveryKeyResponseSchema),
              (status = 400, description = "Invalid device UUID or missing key details"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "Device not found"),
              (status = 500, description = "Encryption or store failure")))]
async fn escrow_recovery_key(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<EscrowRecoveryKeyRequest>,
) -> Result<(StatusCode, Json<EscrowRecoveryKeyResponse>), ApiError> {
    let device_id = parse_device_id(&id)?;
    if req.key_id.trim().is_empty()
        || req.volume_path.trim().is_empty()
        || req.recovery_key.trim().is_empty()
    {
        return Err(ApiError::BadRequest(
            "key_id, volume_path, and recovery_key must be non-empty".to_owned(),
        ));
    }

    let escrow_id = uuid::Uuid::new_v4().to_string();
    let created_at = Utc::now();
    let aad = format!("{device_id}:{}", req.volume_path);
    let sealed = seal_recovery_key(&state.escrow_master_key, aad.as_bytes(), &req.recovery_key)
        .map_err(|err| {
            tracing::error!(%err, "failed to seal recovery key");
            ApiError::Internal
        })?;

    match &state.store {
        DeviceStore::Postgres(pool) => {
            let exists: Option<uuid::Uuid> =
                sqlx::query_scalar("SELECT id FROM devices WHERE id = $1")
                    .bind(device_id.as_uuid())
                    .fetch_optional(pool)
                    .await
                    .map_err(|err| {
                        tracing::error!(%err, "failed to verify device existence");
                        ApiError::Internal
                    })?;
            if exists.is_none() {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            sqlx::query(
                "INSERT INTO recovery_key_escrows (escrow_id, device_id, key_id, volume_path, backend, sealed_key, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&escrow_id)
            .bind(device_id.as_uuid())
            .bind(&req.key_id)
            .bind(&req.volume_path)
            .bind(backend_as_str(req.backend))
            .bind(&sealed)
            .bind(created_at)
            .execute(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to persist escrowed recovery key");
                ApiError::Internal
            })?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if !guard.devices.contains_key(&device_id) {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            guard.recovery_key_escrows.insert(
                escrow_id.clone(),
                StoredRecoveryEscrow {
                    device_id,
                    key_id: req.key_id.clone(),
                    volume_path: req.volume_path.clone(),
                    sealed_key: sealed,
                },
            );
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(EscrowRecoveryKeyResponse {
            escrow_id,
            device_id,
            key_id: req.key_id,
            volume_path: req.volume_path,
            backend: req.backend,
            created_at,
        }),
    ))
}

#[utoipa::path(post, path = "/api/v1/devices/{id}/recovery-keys/{escrow_id}/reveal", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"),
           ("escrow_id" = String, Path, description = "Escrow ID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = api_schema::RevealRecoveryKeyRequestSchema,
    responses((status = 200, description = "Recovery key revealed and audit event recorded", body = api_schema::RevealRecoveryKeyResponseSchema),
              (status = 400, description = "Invalid device UUID or missing reason"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "Escrow not found"),
              (status = 500, description = "Decryption or store failure")))]
async fn reveal_recovery_key(
    State(state): State<AppState>,
    Extension(session): Extension<zorva_core::AdminSessionInfo>,
    Path((id, escrow_id)): Path<(String, String)>,
    Json(req): Json<RevealRecoveryKeyRequest>,
) -> Result<Json<RevealRecoveryKeyResponse>, ApiError> {
    let device_id = parse_device_id(&id)?;
    if req.reason.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "reason is required to reveal a recovery key".to_owned(),
        ));
    }

    let revealed_at = Utc::now();
    let event_id = uuid::Uuid::new_v4().to_string();

    let (key_id, volume_path, sealed_key) = match &state.store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT key_id, volume_path, backend, sealed_key FROM recovery_key_escrows WHERE escrow_id = $1 AND device_id = $2",
            )
            .bind(&escrow_id)
            .bind(device_id.as_uuid())
            .fetch_optional(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to query escrowed recovery key");
                ApiError::Internal
            })?;
            let Some(row) = row else {
                return Err(ApiError::NotFound(format!(
                    "recovery key escrow {escrow_id} not found"
                )));
            };
            let key_id: String = row.try_get("key_id").map_err(|_| ApiError::Internal)?;
            let volume_path: String = row.try_get("volume_path").map_err(|_| ApiError::Internal)?;
            let sealed_key: String = row.try_get("sealed_key").map_err(|_| ApiError::Internal)?;

            sqlx::query(
                "INSERT INTO recovery_key_audit (event_id, escrow_id, device_id, actor, reason, revealed_at) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&event_id)
            .bind(&escrow_id)
            .bind(device_id.as_uuid())
            .bind(&session.user.email)
            .bind(&req.reason)
            .bind(revealed_at)
            .execute(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to record recovery key reveal audit event");
                ApiError::Internal
            })?;

            (key_id, volume_path, sealed_key)
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let stored = guard
                .recovery_key_escrows
                .get(&escrow_id)
                .filter(|e| e.device_id == device_id)
                .ok_or_else(|| {
                    ApiError::NotFound(format!("recovery key escrow {escrow_id} not found"))
                })?
                .clone();
            guard
                .recovery_key_audit
                .entry(device_id)
                .or_default()
                .push(RecoveryKeyAuditEvent {
                    event_id,
                    escrow_id: escrow_id.clone(),
                    device_id,
                    actor: session.user.email,
                    reason: req.reason,
                    revealed_at,
                });
            (stored.key_id, stored.volume_path, stored.sealed_key)
        }
    };

    let aad = format!("{device_id}:{volume_path}");
    let recovery_key = open_recovery_key(&state.escrow_master_key, aad.as_bytes(), &sealed_key)
        .map_err(|err| {
            tracing::error!(%err, "failed to decrypt escrowed recovery key");
            ApiError::Internal
        })?;

    Ok(Json(RevealRecoveryKeyResponse {
        escrow_id,
        device_id,
        key_id,
        recovery_key,
        revealed_at,
    }))
}

#[utoipa::path(get, path = "/api/v1/devices/{id}/recovery-keys/audit", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID")),
    responses((status = 200, description = "Recovery key reveal audit events", body = [api_schema::RecoveryKeyAuditEventSchema]),
              (status = 400, description = "Invalid device UUID"),
              (status = 401, description = "Missing administrator session"),
              (status = 404, description = "Device not found in the in-memory store"),
              (status = 500, description = "Store failure")))]
async fn get_recovery_key_audit(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Vec<RecoveryKeyAuditEvent>>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let events = match &state.store {
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT event_id, escrow_id, actor, reason, revealed_at FROM recovery_key_audit WHERE device_id = $1 ORDER BY revealed_at DESC",
            )
            .bind(device_id.as_uuid())
            .fetch_all(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to fetch recovery key audit events");
                ApiError::Internal
            })?;
            rows.into_iter()
                .map(|row| -> Result<RecoveryKeyAuditEvent, ApiError> {
                    Ok(RecoveryKeyAuditEvent {
                        event_id: row.try_get("event_id").map_err(|_| ApiError::Internal)?,
                        escrow_id: row.try_get("escrow_id").map_err(|_| ApiError::Internal)?,
                        device_id,
                        actor: row.try_get("actor").map_err(|_| ApiError::Internal)?,
                        reason: row.try_get("reason").map_err(|_| ApiError::Internal)?,
                        revealed_at: row.try_get("revealed_at").map_err(|_| ApiError::Internal)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.devices.contains_key(&device_id) {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            guard
                .recovery_key_audit
                .get(&device_id)
                .cloned()
                .unwrap_or_default()
        }
    };
    Ok(Json(events))
}

/// Exchanges device inventory and protection events for signed policy and queued commands.
#[utoipa::path(
    post, path = "/api/v1/sync", security(("device_certificate" = [])),
    request_body = api_schema::SyncRequestSchema,
    responses(
        (status = 200, description = "Device synchronized", body = api_schema::SyncResponseSchema),
        (status = 400, description = "Invalid hostname or protection event page"),
        (status = 401, description = "Missing or unrecognized device certificate"),
        (status = 403, description = "Certificate or device is revoked, expired, or belongs to another device"),
        (status = 422, description = "Agent details are malformed or incomplete"),
        (status = 500, description = "Storage, policy signing, or synchronization failure")
    )
)]
#[expect(
    clippy::too_many_lines,
    reason = "Syncs posture, checks, exceptions, group inheritance, commands, and non-blocking alerts"
)]
async fn sync_device(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
    Json(req): Json<SyncRequest>,
) -> Result<Json<SyncResponse>, ApiError> {
    let presented_fingerprint = peer
        .as_ref()
        .and_then(|Extension(ConnectInfo(peer))| peer.fingerprint.clone());
    require_device_tls_identity(&state.store, req.device_id, peer).await?;
    protection_events::validate_page(req.protection_events.as_ref())?;
    if let Some(details) = req.status.agent.as_ref() {
        details
            .validate()
            .map_err(|err| ApiError::Unprocessable(err.to_string()))?;
    }

    let hostname = validate_hostname(&req.hostname)
        .map_err(|e| ApiError::BadRequest(e.to_string()))?
        .to_owned();

    // Use this authenticated request. A concurrent sync may replace the stored claims.
    let effective =
        zorva_core::EffectiveCapabilities::for_device(req.platform, req.status.agent.as_ref());
    let mut status = req.status;
    if let Some(ref fp) = req.flatpak {
        status.flatpak_summary = Some(fp.summary.clone());
    }
    if let Some(ref fw) = req.firmware {
        status.firmware_summary = Some(fw.summary.clone());
    }
    if let Some(ref inv) = req.packages {
        status.package_summary = inv.summary.clone();
    }

    let synced_at = Utc::now();
    // Only the receiving server can attest to contact. Offline replay must not refresh it.
    status.last_contact = Some(synced_at);
    let claimed_complete = status
        .check_results_complete
        .unwrap_or(!status.check_results.is_empty());
    let checks_complete = if claimed_complete {
        if let Some(observed) = status.check_policy_fingerprint.as_deref() {
            let current = raw_device(&state.store, req.device_id).await?;
            let desired = fleet::effective_policy_without_exceptions(
                &state.store,
                req.device_id,
                &current.spec,
            )
            .await?;
            let expected = zorva_core::check_policy_fingerprint(&desired.checks)
                .map_err(|_| ApiError::Internal)?;
            observed == expected
                && check_results_match_policy(&desired.checks, &status.check_results)
        } else {
            false
        }
    } else {
        false
    };
    status.check_results_complete = Some(checks_complete);
    if !checks_complete {
        status.check_results.clear();
    }
    let check_results = status.check_results.clone();
    let catalog_snapshot = if req.check_catalog.is_empty() {
        checks_store::device_catalog(&state.store, req.device_id).await?
    } else {
        req.check_catalog
            .iter()
            .cloned()
            .map(|definition| (definition.id.clone(), definition))
            .collect()
    };
    let excepted_ids: std::collections::BTreeSet<zorva_core::CheckId> =
        exceptions::active_excepted_map_for_device(&state.store, req.device_id, synced_at)
            .await?
            .into_keys()
            .collect();
    let status_times = checks_store::status_times(&state.store, Some(req.device_id)).await?;
    let (computed_state, _) = checks_store::score_device_results(
        (req.device_id, req.platform),
        &check_results,
        &status_times,
        &catalog_snapshot,
        &excepted_ids,
        synced_at,
        synced_at,
    );
    status.state = if checks_complete {
        computed_state
    } else {
        zorva_core::DeviceState::Stale
    };
    status.compliant = status.state == zorva_core::DeviceState::Compliant;
    let incoming_tamper_events = req.tamper_events;

    let (enrollment, spec, sequence) = upsert_synced_device(
        &state.store,
        req.device_id,
        hostname,
        req.platform,
        req.form_factor,
        status,
        req.packages,
        req.flatpak,
        req.firmware,
        synced_at,
    )
    .await?;

    // The fingerprint was authenticated above; record actual use, not merely issuance.
    if let Some(fingerprint) = presented_fingerprint {
        record_certificate_usage(&state.store, req.device_id, &fingerprint, synced_at).await?;
    }

    let (protection_events_ack, _) = protection_events::record_page(
        &state.store,
        req.device_id,
        req.protection_events.as_ref(),
        webhooks::configured(),
    )
    .await?;
    checks_store::store_device_catalog(&state.store, req.device_id, req.check_catalog).await?;

    if !check_results.is_empty() {
        let transitions = checks_store::persist_check_results(
            &state.store,
            req.device_id,
            &check_results,
            synced_at,
        )
        .await?;
        alerts::dispatch_check_transitions(
            &state.store,
            &state.escrow_master_key,
            req.device_id,
            &transitions,
            &catalog_snapshot,
            &excepted_ids,
            synced_at,
        );
    }

    if checks_complete {
        checks_store::retain_snapshot(&state.store, req.device_id, &check_results).await?;
    }

    if !incoming_tamper_events.is_empty() {
        record_tamper_events(&state.store, req.device_id, &incoming_tamper_events).await?;
        alerts::dispatch_alert_background(
            state.store.clone(),
            state.escrow_master_key,
            zorva_core::AlertPayload {
                event_id: uuid::Uuid::new_v4().to_string(),
                event_kind: zorva_core::AlertEventKind::TamperEvent,
                title: "Tamper event reported".to_owned(),
                message: format!(
                    "Device {} reported {} tamper event(s)",
                    req.device_id,
                    incoming_tamper_events.len()
                ),
                device_id: Some(req.device_id),
                dedup_key: format!("tamper:{}", req.device_id),
                occurred_at: synced_at,
            },
        );
    }

    let spec = fleet::apply_group_inheritance(&state.store, req.device_id, &spec).await?;
    let bundle = sign_device_bundle(&state, req.device_id, sequence, synced_at, &spec).await?;
    // Re-check queued commands against the capabilities declared by this sync, so that a
    // downgrade withdraws commands that were queued under an earlier claim.
    let pending_commands: Vec<_> = commands::load_pending_commands(&state.store, req.device_id)
        .await?
        .into_iter()
        .filter(|command| effective.allows(command.payload.kind.required_capability()))
        .collect();
    let hash_list =
        deep_scan::lists::list_for_sync(&state, req.device_id, req.hash_list_version, synced_at)
            .await?;

    Ok(Json(SyncResponse {
        enrollment,
        spec,
        synced_at,
        signed_bundle: Some(bundle),
        pending_commands,
        protection_events_ack,
        hash_list,
    }))
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "atomically upserts sync fields and transition alerts in both stores"
)]
async fn upsert_synced_device(
    store: &DeviceStore,
    device_id: DeviceId,
    hostname: String,
    platform: Platform,
    form_factor: FormFactor,
    status: DeviceStatus,
    packages: Option<PackageInventory>,
    flatpak: Option<FlatpakInventory>,
    firmware: Option<FirmwareInventory>,
    synced_at: chrono::DateTime<Utc>,
) -> Result<(EnrollmentState, DeviceSpec, u64), ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let platform_json = serialize_enum(&platform)?;
            let form_factor_json = serialize_enum(&form_factor)?;
            let enrollment_json = serialize_enum(&EnrollmentState::Enrolled)?;
            let default_spec = DeviceSpec::default();
            let mut transaction = pool.begin().await.map_err(|_| ApiError::Internal)?;
            // The row lock makes the state transition and scheduled alert atomic.
            let previous_state: Option<String> = sqlx::query_scalar::<_, Option<String>>(
                "SELECT COALESCE(status->>'_last_confirmed_check_state', status->>'state') FROM devices WHERE id = $1 FOR UPDATE",
            )
            .bind(device_id.as_uuid())
            .fetch_optional(&mut *transaction)
            .await
            .map_err(|_| ApiError::Internal)?
            .flatten();
            let confirmed = if status.check_results_complete == Some(false) {
                previous_state.clone()
            } else {
                Some(status.state.as_str().to_owned())
            };
            let entered_noncompliant = confirmed.as_deref() == Some("non_compliant")
                && previous_state.as_deref() != Some("non_compliant");
            let recovered = confirmed.as_deref() != Some("non_compliant")
                && previous_state.as_deref() == Some("non_compliant");

            let row = sqlx::query(
                r"
                INSERT INTO devices (id, hostname, platform, form_factor, enrollment, spec, status, packages, flatpak, firmware, updated_at, policy_sequence)
                VALUES ($1, $2, $3, $4, $5, $6,
                    CASE WHEN $12::text IS NULL THEN $7::jsonb ELSE jsonb_set($7::jsonb, '{_last_confirmed_check_state}', to_jsonb($12::text), true) END,
                    $8, $9, $10, $11, 1)
                ON CONFLICT (id) DO UPDATE SET
                    hostname = EXCLUDED.hostname,
                    platform = EXCLUDED.platform,
                    form_factor = EXCLUDED.form_factor,
                    enrollment = EXCLUDED.enrollment,
                    status = CASE WHEN (devices.status->>'last_contact')::timestamptz > $11
                        THEN jsonb_set(EXCLUDED.status, '{last_contact}', devices.status->'last_contact')
                        ELSE EXCLUDED.status END,
                    packages = COALESCE(EXCLUDED.packages, devices.packages),
                    flatpak = COALESCE(EXCLUDED.flatpak, devices.flatpak),
                    firmware = COALESCE(EXCLUDED.firmware, devices.firmware),
                    updated_at = EXCLUDED.updated_at,
                    policy_sequence = devices.policy_sequence + 1
                RETURNING enrollment, spec, policy_sequence
                ",
            )
            .bind(device_id.as_uuid())
            .bind(&hostname)
            .bind(&platform_json)
            .bind(&form_factor_json)
            .bind(&enrollment_json)
            .bind(sqlx::types::Json(&default_spec))
            .bind(sqlx::types::Json(&status))
            .bind(packages.as_ref().map(sqlx::types::Json))
            .bind(flatpak.as_ref().map(sqlx::types::Json))
            .bind(firmware.as_ref().map(sqlx::types::Json))
            .bind(synced_at)
            .bind(&confirmed)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to upsert device in PostgreSQL");
                ApiError::Internal
            })?;
            agent_details::store_postgres(&mut transaction, device_id, status.agent.as_ref())
                .await?;

            let enrolled_str: String = row.try_get("enrollment").map_err(|_| ApiError::Internal)?;
            let enrollment: EnrollmentState = deserialize_enum(&enrolled_str)?;
            let spec: sqlx::types::Json<DeviceSpec> =
                row.try_get("spec").map_err(|_| ApiError::Internal)?;
            let seq_raw: i64 = row
                .try_get("policy_sequence")
                .map_err(|_| ApiError::Internal)?;
            let sequence = u64::try_from(seq_raw).map_err(|_| ApiError::Internal)?;
            if recovered {
                alert_schedule::cancel_noncompliant_postgres(
                    &mut transaction,
                    device_id,
                    synced_at,
                )
                .await?;
            }
            if entered_noncompliant {
                alert_schedule::enqueue_noncompliant_postgres(
                    &mut transaction,
                    device_id,
                    sequence,
                    synced_at,
                )
                .await?;
            }
            transaction.commit().await.map_err(|_| ApiError::Internal)?;
            Ok((enrollment, spec.0, sequence))
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let previous_confirmed = guard.devices.get(&device_id).and_then(|device| {
                device
                    .last_confirmed_check_state
                    .or(Some(device.record.status.state))
            });
            let confirmed = if status.check_results_complete == Some(false) {
                previous_confirmed
            } else {
                Some(status.state)
            };
            let previous_noncompliant =
                previous_confirmed == Some(zorva_core::DeviceState::NonCompliant);
            let entered_noncompliant =
                confirmed == Some(zorva_core::DeviceState::NonCompliant) && !previous_noncompliant;
            let recovered =
                confirmed != Some(zorva_core::DeviceState::NonCompliant) && previous_noncompliant;
            let entry = guard
                .devices
                .entry(device_id)
                .and_modify(|existing| {
                    existing.record.hostname.clone_from(&hostname);
                    existing.record.platform = platform;
                    existing.record.form_factor = form_factor;
                    existing.record.enrollment = EnrollmentState::Enrolled;
                    let latest_contact =
                        existing.record.status.last_contact.max(status.last_contact);
                    existing.record.status = status.clone();
                    existing.record.status.last_contact = latest_contact;
                    existing.last_confirmed_check_state = confirmed;
                    if packages.is_some() {
                        existing.packages.clone_from(&packages);
                    }
                    if flatpak.is_some() {
                        existing.flatpak.clone_from(&flatpak);
                    }
                    if firmware.is_some() {
                        existing.firmware.clone_from(&firmware);
                    }
                    existing.policy_sequence = existing.policy_sequence.saturating_add(1);
                })
                .or_insert_with(|| StoredDevice {
                    record: DeviceRecord {
                        id: device_id,
                        hostname,
                        platform,
                        form_factor,
                        enrollment: EnrollmentState::Enrolled,
                        spec: DeviceSpec::default(),
                        status,
                    },
                    packages,
                    flatpak,
                    firmware,
                    policy_sequence: 1,
                    last_confirmed_check_state: confirmed,
                });
            let result = (
                entry.record.enrollment,
                entry.record.spec.clone(),
                entry.policy_sequence,
            );
            if recovered {
                alert_schedule::cancel_noncompliant_memory(&mut guard.alerts, device_id, synced_at);
            }
            if entered_noncompliant {
                alert_schedule::enqueue_noncompliant_memory(
                    &mut guard.alerts,
                    device_id,
                    result.2,
                    synced_at,
                );
            }
            Ok(result)
        }
    }
}

async fn sign_device_bundle(
    state: &AppState,
    device_id: DeviceId,
    sequence: u64,
    issued_at: chrono::DateTime<Utc>,
    spec: &DeviceSpec,
) -> Result<zorva_core::SignedPolicyBundle, ApiError> {
    let active_key = {
        let guard = state.signing_keys.read().await;
        guard.last().cloned().ok_or(ApiError::Internal)?
    };
    active_key
        .sign(&PolicyBundlePayload {
            version: POLICY_BUNDLE_SCHEMA_VERSION,
            device_id,
            sequence,
            issued_at,
            expires_at: None,
            spec: spec.clone(),
        })
        .map_err(|err| {
            tracing::error!(%err, "failed to sign policy bundle");
            ApiError::Internal
        })
}

#[utoipa::path(post, path = "/api/v1/devices/{id}/unenroll-token", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = Option<api_schema::UnenrollTokenIssueSchema>,
    responses((status = 201, description = "Single-use token issued", body = api_schema::UnenrollTokenResponseSchema),
              (status = 400, description = "Invalid device UUID"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "Device not found"),
              (status = 500, description = "Store or token generation failure")))]
async fn issue_unenroll_token(
    State(state): State<AppState>,
    Path(id): Path<String>,
    req: Option<Json<UnenrollTokenIssueRequest>>,
) -> Result<(StatusCode, Json<UnenrollTokenResponse>), ApiError> {
    let device_id = parse_device_id(&id)?;
    let ttl_secs = req
        .and_then(|Json(r)| r.ttl_secs)
        .unwrap_or(300)
        .clamp(30, 3600);
    let ttl_i64 = i64::try_from(ttl_secs).unwrap_or(300);
    let expires_at = Utc::now() + ChronoDuration::seconds(ttl_i64);
    let token = generate_random_token().map_err(|_| ApiError::Internal)?;
    let token_hash = hash_token_hex(&token);

    match &state.store {
        DeviceStore::Postgres(pool) => {
            let exists = sqlx::query("SELECT 1 FROM devices WHERE id = $1")
                .bind(device_id.as_uuid())
                .fetch_optional(pool)
                .await
                .map_err(|err| {
                    tracing::error!(%err, "failed to verify device before issuing unenroll token");
                    ApiError::Internal
                })?;
            if exists.is_none() {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            sqlx::query(
                "INSERT INTO unenroll_tokens (token_hash, device_id, expires_at) VALUES ($1, $2, $3)",
            )
            .bind(&token_hash)
            .bind(device_id.as_uuid())
            .bind(expires_at)
            .execute(pool)
            .await
            .map_err(|err| {
                tracing::error!(%err, "failed to persist unenroll token");
                ApiError::Internal
            })?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if !guard.devices.contains_key(&device_id) {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            guard.unenroll_tokens.insert(
                token_hash,
                StoredUnenrollToken {
                    device_id,
                    expires_at,
                    used_at: None,
                },
            );
        }
    }

    Ok((
        StatusCode::CREATED,
        Json(UnenrollTokenResponse {
            device_id,
            token,
            expires_at,
        }),
    ))
}

#[utoipa::path(post, path = "/api/v1/devices/{id}/unenroll",
    params(("id" = String, Path, description = "Device UUID")),
    request_body = api_schema::UnenrollVerifyRequestSchema,
    responses((status = 200, description = "Token consumed and device unenrolled", body = api_schema::UnenrollVerifyResponseSchema),
              (status = 400, description = "Invalid device UUID"),
              (status = 403, description = "Invalid, expired, consumed or mismatched token"),
              (status = 404, description = "Device not found"),
              (status = 500, description = "Store failure")))]
async fn verify_unenroll(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<UnenrollVerifyRequest>,
) -> Result<Json<UnenrollVerifyResponse>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let token = req.token.trim();
    if token.is_empty() {
        record_failed_unenroll(
            &state.store,
            device_id,
            TamperEventKind::InvalidUnenrollToken,
            "empty unenrollment token presented",
        )
        .await;
        return Err(ApiError::Forbidden("invalid unenrollment token".to_owned()));
    }

    let token_hash = hash_token_hex(token);
    let now = Utc::now();

    let response = match &state.store {
        DeviceStore::Postgres(pool) => {
            verify_unenroll_postgres(pool, device_id, &token_hash, now).await?
        }
        DeviceStore::Memory(mem) => {
            verify_unenroll_memory(mem, device_id, &token_hash, now).await?
        }
    };
    if let Err(error) = bootstrap_alloc::begin_device_unenroll_removal(
        &state.store,
        state.wireguard_host(),
        state.public_enroll(),
        device_id,
    )
    .await
    {
        tracing::warn!(%error, %device_id, "deferred WireGuard peer removal; address remains reserved");
    }
    Ok(response)
}

async fn verify_unenroll_postgres(
    pool: &PgPool,
    device_id: DeviceId,
    token_hash: &str,
    now: DateTime<Utc>,
) -> Result<Json<UnenrollVerifyResponse>, ApiError> {
    let device_exists = sqlx::query("SELECT 1 FROM devices WHERE id = $1")
        .bind(device_id.as_uuid())
        .fetch_optional(pool)
        .await
        .map_err(|_| ApiError::Internal)?;
    if device_exists.is_none() {
        return Err(ApiError::NotFound(format!("device {device_id} not found")));
    }

    let row = sqlx::query(
        "SELECT device_id, expires_at, used_at FROM unenroll_tokens WHERE token_hash = $1",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await
    .map_err(|_| ApiError::Internal)?;

    let Some(row) = row else {
        record_failed_unenroll_pg(
            pool,
            device_id,
            TamperEventKind::InvalidUnenrollToken,
            "unknown unenrollment token presented",
        )
        .await;
        return Err(ApiError::Forbidden("invalid unenrollment token".to_owned()));
    };

    let token_device: Uuid = row.try_get("device_id").map_err(|_| ApiError::Internal)?;
    let expires_at: DateTime<Utc> = row.try_get("expires_at").map_err(|_| ApiError::Internal)?;
    let used_at: Option<DateTime<Utc>> = row.try_get("used_at").map_err(|_| ApiError::Internal)?;

    if token_device != device_id.as_uuid() || used_at.is_some() {
        record_failed_unenroll_pg(
            pool,
            device_id,
            TamperEventKind::InvalidUnenrollToken,
            "unenrollment token already used or bound to another device",
        )
        .await;
        return Err(ApiError::Forbidden("invalid unenrollment token".to_owned()));
    }

    if now > expires_at {
        record_failed_unenroll_pg(
            pool,
            device_id,
            TamperEventKind::ExpiredUnenrollToken,
            "expired unenrollment token presented",
        )
        .await;
        return Err(ApiError::Forbidden(
            "unenrollment token has expired".to_owned(),
        ));
    }

    let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
    let updated = sqlx::query(
        "UPDATE unenroll_tokens SET used_at = $1 WHERE token_hash = $2 AND used_at IS NULL",
    )
    .bind(now)
    .bind(token_hash)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::Forbidden(
            "unenrollment token already consumed".to_owned(),
        ));
    }

    let revoked_json = serialize_enum(&EnrollmentState::Revoked)?;
    let device_update =
        sqlx::query("UPDATE devices SET enrollment = $1, updated_at = $2 WHERE id = $3")
            .bind(&revoked_json)
            .bind(now)
            .bind(device_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    if device_update.rows_affected() == 0 {
        return Err(ApiError::NotFound(format!("device {device_id} not found")));
    }
    tx.commit().await.map_err(|_| ApiError::Internal)?;

    Ok(Json(UnenrollVerifyResponse {
        device_id,
        enrollment: EnrollmentState::Revoked,
        unenrolled_at: now,
    }))
}

async fn verify_unenroll_memory(
    mem: &Arc<RwLock<MemoryStore>>,
    device_id: DeviceId,
    token_hash: &str,
    now: DateTime<Utc>,
) -> Result<Json<UnenrollVerifyResponse>, ApiError> {
    let mut guard = mem.write().await;
    if !guard.devices.contains_key(&device_id) {
        return Err(ApiError::NotFound(format!("device {device_id} not found")));
    }

    let validation = match guard.unenroll_tokens.get(token_hash) {
        None => Err((
            TamperEventKind::InvalidUnenrollToken,
            "unknown unenrollment token presented",
            "invalid unenrollment token",
        )),
        Some(tok) if tok.device_id != device_id || tok.used_at.is_some() => Err((
            TamperEventKind::InvalidUnenrollToken,
            "unenrollment token already used or bound to another device",
            "invalid unenrollment token",
        )),
        Some(tok) if now > tok.expires_at => Err((
            TamperEventKind::ExpiredUnenrollToken,
            "expired unenrollment token presented",
            "unenrollment token has expired",
        )),
        Some(_) => Ok(()),
    };

    if let Err((kind, detail, err_msg)) = validation {
        tracing::warn!(%device_id, %kind, "{detail}");
        guard
            .tamper_events
            .entry(device_id)
            .or_default()
            .push(TamperEvent {
                id: Uuid::new_v4(),
                kind,
                detail: detail.to_owned(),
                occurred_at: now,
            });
        return Err(ApiError::Forbidden(err_msg.to_owned()));
    }

    if let Some(tok) = guard.unenroll_tokens.get_mut(token_hash) {
        tok.used_at = Some(now);
    }
    if let Some(dev) = guard.devices.get_mut(&device_id) {
        dev.record.enrollment = EnrollmentState::Revoked;
    }

    Ok(Json(UnenrollVerifyResponse {
        device_id,
        enrollment: EnrollmentState::Revoked,
        unenrolled_at: now,
    }))
}

#[utoipa::path(get, path = "/api/v1/devices/{id}/tamper-events", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID")),
    responses((status = 200, description = "Device tamper events", body = api_schema::TamperEventsResponseSchema),
              (status = 400, description = "Invalid device UUID"),
              (status = 401, description = "Missing administrator session"),
              (status = 404, description = "Device not found"),
              (status = 500, description = "Store failure")))]
async fn get_tamper_events(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<TamperEventsResponse>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let events = match &state.store {
        DeviceStore::Postgres(pool) => {
            let exists = sqlx::query("SELECT 1 FROM devices WHERE id = $1")
                .bind(device_id.as_uuid())
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            if exists.is_none() {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            let rows = sqlx::query(
                "SELECT id, kind, detail, occurred_at FROM tamper_events WHERE device_id = $1 ORDER BY occurred_at DESC",
            )
            .bind(device_id.as_uuid())
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;

            rows.into_iter()
                .map(|row| {
                    let event_id: Uuid = row.try_get("id").map_err(|_| ApiError::Internal)?;
                    let kind_raw: String = row.try_get("kind").map_err(|_| ApiError::Internal)?;
                    let kind: TamperEventKind = deserialize_enum(&kind_raw)?;
                    let detail: String = row.try_get("detail").map_err(|_| ApiError::Internal)?;
                    let occurred_at: DateTime<Utc> =
                        row.try_get("occurred_at").map_err(|_| ApiError::Internal)?;
                    Ok(TamperEvent {
                        id: event_id,
                        kind,
                        detail,
                        occurred_at,
                    })
                })
                .collect::<Result<Vec<_>, ApiError>>()?
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.devices.contains_key(&device_id) {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            guard
                .tamper_events
                .get(&device_id)
                .cloned()
                .unwrap_or_default()
        }
    };
    Ok(Json(TamperEventsResponse { events }))
}

async fn record_tamper_events(
    store: &DeviceStore,
    device_id: DeviceId,
    events: &[TamperEvent],
) -> Result<(), ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            for event in events {
                let kind_json = serialize_enum(&event.kind)?;
                sqlx::query(
                    "INSERT INTO tamper_events (id, device_id, kind, detail, occurred_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (id) DO NOTHING",
                )
                .bind(event.id)
                .bind(device_id.as_uuid())
                .bind(&kind_json)
                .bind(&event.detail)
                .bind(event.occurred_at)
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            }
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let entry = guard.tamper_events.entry(device_id).or_default();
            for event in events {
                if !entry.iter().any(|existing| existing.id == event.id) {
                    entry.push(event.clone());
                }
            }
        }
    }
    Ok(())
}

async fn record_failed_unenroll(
    store: &DeviceStore,
    device_id: DeviceId,
    kind: TamperEventKind,
    detail: &str,
) {
    tracing::warn!(%device_id, %kind, "{detail}");
    if let DeviceStore::Postgres(pool) = store {
        record_failed_unenroll_pg(pool, device_id, kind, detail).await;
    } else if let DeviceStore::Memory(mem) = store {
        let mut guard = mem.write().await;
        if guard.devices.contains_key(&device_id) {
            guard
                .tamper_events
                .entry(device_id)
                .or_default()
                .push(TamperEvent {
                    id: Uuid::new_v4(),
                    kind,
                    detail: detail.to_owned(),
                    occurred_at: Utc::now(),
                });
        }
    }
}

async fn record_failed_unenroll_pg(
    pool: &PgPool,
    device_id: DeviceId,
    kind: TamperEventKind,
    detail: &str,
) {
    tracing::warn!(%device_id, %kind, "{detail}");
    if let Ok(kind_json) = serialize_enum(&kind) {
        let _ = sqlx::query(
            "INSERT INTO tamper_events (id, device_id, kind, detail, occurred_at) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(Uuid::new_v4())
        .bind(device_id.as_uuid())
        .bind(kind_json)
        .bind(detail)
        .bind(Utc::now())
        .execute(pool)
        .await;
    }
}

/// Enrolls a device using a signed proof-of-possession request.
#[utoipa::path(
    post, path = "/api/v1/enroll/csr",
    params(
        ("x-enrollment-token" = Option<String>, Header, description = "Bootstrap token when configured, or enrollment-code token when a CA pin is supplied; required on the public listener"),
        ("x-enrollment-policy" = Option<String>, Header, description = "Confirmed settings fingerprint or none, required for Windows codes"),
        ("x-enrollment-ca-pin" = Option<String>, Header, description = "CA SHA-256 fingerprint for enrollment-code redemption; required on the public listener")
    ),
    request_body = api_schema::CsrEnrollRequestSchema,
    responses(
        (status = 200, description = "Existing Windows identity recovered", body = api_schema::CsrEnrollResponseSchema),
        (status = 201, description = "Device enrolled and client certificate issued", body = api_schema::CsrEnrollResponseSchema),
        (status = 400, description = "Invalid request, CSR or CA pin"),
        (status = 401, description = "Missing or invalid enrollment token"),
        (status = 403, description = "Enrollment not allowed or CA pin mismatch"),
        (status = 500, description = "Enrollment or storage failure")
    )
)]
async fn enroll_csr(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CsrEnrollRequest>,
) -> Result<(StatusCode, Json<CsrEnrollResponse>), ApiError> {
    let provided = headers
        .get("x-enrollment-token")
        .and_then(|v| v.to_str().ok());
    if let Some(pin) = headers.get("x-enrollment-ca-pin") {
        let pin = pin
            .to_str()
            .map_err(|_| ApiError::BadRequest("invalid CA fingerprint".to_owned()))?;
        let token = provided
            .ok_or_else(|| ApiError::Unauthorized("enrollment code is required".to_owned()))?;
        let reviewed = headers
            .get("x-enrollment-policy")
            .and_then(|v| v.to_str().ok());
        if req.platform == Platform::Windows && reviewed.is_none() {
            return Err(ApiError::BadRequest(
                "Windows requires a confirmed enrollment policy.".into(),
            ));
        }
        return enrollment::enroll_reviewed(&state, token, pin, req, reviewed).await;
    }
    if let Some(expected) = &state.enrollment_token
        && provided != Some(expected.as_str())
    {
        return Err(ApiError::Unauthorized(
            "missing or invalid bootstrap enrollment token".to_owned(),
        ));
    }

    enrollment::enroll_bootstrap_csr(&state, req).await
}

/// Rotates a device certificate using its current active client certificate.
#[utoipa::path(
    post, path = "/api/v1/enroll/renew", security(("device_certificate" = [])),
    request_body = api_schema::CertRenewRequestSchema,
    responses(
        (status = 200, description = "New client certificate issued", body = api_schema::CertRenewResponseSchema),
        (status = 400, description = "Invalid CSR"),
        (status = 401, description = "Client certificate is missing or does not match"),
        (status = 403, description = "Device or certificate is revoked"),
        (status = 500, description = "Certificate or storage failure")
    )
)]
async fn renew_cert(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
    Json(req): Json<CertRenewRequest>,
) -> Result<Json<CertRenewResponse>, ApiError> {
    let pubkey = verify_device_csr(&req.csr).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    ensure_device_not_revoked(&state.store, req.csr.device_id).await?;
    let claimed_fingerprint = req.current_fingerprint_sha256.trim();
    if peer
        .as_ref()
        .and_then(|Extension(ConnectInfo(peer))| peer.fingerprint.as_deref())
        != Some(claimed_fingerprint)
    {
        return Err(ApiError::Unauthorized(
            "certificate renewal requires the current TLS client certificate".to_owned(),
        ));
    }
    verify_active_client_cert(&state.store, req.csr.device_id, claimed_fingerprint).await?;

    let cert = state
        .device_ca
        .issue_client_cert(req.csr.device_id, &pubkey, 86_400)
        .map_err(|_| ApiError::Internal)?;
    let identity = enrollment::csr_identity_sha256(&req.csr)?;
    store_device_cert(
        &state.store,
        req.csr.device_id,
        &cert,
        req.csr.tpm_backed,
        Some(&identity),
    )
    .await?;

    Ok(Json(CertRenewResponse {
        enrollment: EnrollmentState::Enrolled,
        certificate: cert,
    }))
}

#[utoipa::path(post, path = "/api/v1/devices/{id}/revoke", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses((status = 200, description = "Device and certificates revoked", body = api_schema::RevokeDeviceResponseSchema),
              (status = 400, description = "Invalid device UUID"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "Device not found"),
              (status = 500, description = "Store failure")))]
async fn revoke_device(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<RevokeDeviceResponse>, ApiError> {
    let device_id = parse_device_id(&id)?;
    let now = Utc::now();

    match &state.store {
        DeviceStore::Postgres(pool) => {
            let revoked_json = serialize_enum(&EnrollmentState::Revoked)?;
            let updated =
                sqlx::query("UPDATE devices SET enrollment = $1, updated_at = $2 WHERE id = $3")
                    .bind(&revoked_json)
                    .bind(now)
                    .bind(device_id.as_uuid())
                    .execute(pool)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            if updated.rows_affected() == 0 {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            }
            sqlx::query(
                "UPDATE device_certificates SET revoked_at = $1 WHERE device_id = $2 AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(device_id.as_uuid())
            .execute(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let Some(dev) = guard.devices.get_mut(&device_id) else {
                return Err(ApiError::NotFound(format!("device {device_id} not found")));
            };
            dev.record.enrollment = EnrollmentState::Revoked;
            for cert in guard.certificates.values_mut() {
                if cert.device_id == device_id && cert.revoked_at.is_none() {
                    cert.revoked_at = Some(now);
                }
            }
        }
    }

    Ok(Json(RevokeDeviceResponse {
        device_id,
        enrollment: EnrollmentState::Revoked,
        revoked_at: now,
    }))
}

async fn store_device_cert(
    store: &DeviceStore,
    device_id: DeviceId,
    cert: &zorva_core::ClientCertBundle,
    tpm_backed: bool,
    identity_sha256: Option<&str>,
) -> Result<(), ApiError> {
    match store {
        DeviceStore::Postgres(pool) => {
            let mut connection = pool.acquire().await.map_err(|_| ApiError::Internal)?;
            store_postgres_device_cert(
                &mut connection,
                device_id,
                cert,
                tpm_backed,
                identity_sha256,
            )
            .await?;
        }
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard.certificates.insert(
                cert.fingerprint_sha256.clone(),
                StoredDeviceCert {
                    device_id,
                    fingerprint_sha256: cert.fingerprint_sha256.clone(),
                    not_after: cert.not_after,
                    revoked_at: None,
                    identity_sha256: identity_sha256.map(str::to_owned),
                },
            );
        }
    }
    Ok(())
}

pub(crate) async fn store_postgres_device_cert(
    connection: &mut sqlx::PgConnection,
    device_id: DeviceId,
    cert: &zorva_core::ClientCertBundle,
    tpm_backed: bool,
    identity_sha256: Option<&str>,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO device_certificates (serial_hex, device_id, tenant_id, fingerprint_sha256, not_before, not_after, tpm_backed, identity_sha256)
         VALUES ($1, $2, COALESCE((SELECT tenant_id FROM devices WHERE id = $2), $8), $3, $4, $5, $6, $7)",
    )
    .bind(&cert.serial_hex)
    .bind(device_id.as_uuid())
    .bind(&cert.fingerprint_sha256)
    .bind(cert.not_before)
    .bind(cert.not_after)
    .bind(tpm_backed)
    .bind(identity_sha256)
    .bind(tenancy::DEFAULT_TENANT_ID)
    .execute(connection)
            .await
            .map_err(|_| ApiError::Internal)?;
    Ok(())
}

async fn ensure_device_not_revoked(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<(), ApiError> {
    let is_revoked = match store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query("SELECT enrollment FROM devices WHERE id = $1")
                .bind(device_id.as_uuid())
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            match row {
                Some(r) => {
                    let raw: String = r.try_get("enrollment").map_err(|_| ApiError::Internal)?;
                    let state: EnrollmentState = deserialize_enum(&raw)?;
                    state == EnrollmentState::Revoked
                }
                None => false,
            }
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            guard
                .devices
                .get(&device_id)
                .is_some_and(|d| d.record.enrollment == EnrollmentState::Revoked)
        }
    };

    if is_revoked {
        return Err(ApiError::Forbidden(format!(
            "device {device_id} enrollment has been revoked"
        )));
    }
    Ok(())
}

async fn record_certificate_usage(
    store: &DeviceStore,
    device_id: DeviceId,
    fingerprint: &str,
    observed_at: DateTime<Utc>,
) -> Result<(), ApiError> {
    let observed_at = DateTime::from_timestamp_micros(observed_at.timestamp_micros())
        .ok_or(ApiError::Internal)?;
    match store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let entry = guard
                .certificate_usage
                .entry(device_id)
                .or_insert_with(|| (fingerprint.to_owned(), observed_at, observed_at));
            if observed_at > entry.1 {
                if entry.0 != fingerprint {
                    fingerprint.clone_into(&mut entry.0);
                    entry.2 = observed_at;
                }
                entry.1 = observed_at;
            }
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query("INSERT INTO device_certificate_usage (device_id, fingerprint_sha256, observed_at, fingerprint_since) VALUES ($1, $2, $3, $3) ON CONFLICT (device_id) DO UPDATE SET fingerprint_since = CASE WHEN device_certificate_usage.fingerprint_sha256 <> EXCLUDED.fingerprint_sha256 THEN EXCLUDED.observed_at ELSE device_certificate_usage.fingerprint_since END, fingerprint_sha256 = EXCLUDED.fingerprint_sha256, observed_at = EXCLUDED.observed_at WHERE device_certificate_usage.observed_at < EXCLUDED.observed_at")
                .bind(device_id.as_uuid()).bind(fingerprint).bind(observed_at).execute(pool).await.map_err(|_| ApiError::Internal)?;
        }
    }
    Ok(())
}

async fn require_device_tls_identity(
    store: &DeviceStore,
    device_id: DeviceId,
    peer: Option<Extension<ConnectInfo<tls::TlsPeer>>>,
) -> Result<(), ApiError> {
    let fingerprint = peer
        .and_then(|Extension(ConnectInfo(peer))| peer.fingerprint)
        .ok_or_else(|| ApiError::Unauthorized("a TLS client certificate is required".to_owned()))?;
    verify_active_client_cert(store, device_id, &fingerprint).await?;
    ensure_device_not_revoked(store, device_id).await
}

async fn verify_active_client_cert(
    store: &DeviceStore,
    device_id: DeviceId,
    fingerprint: &str,
) -> Result<(), ApiError> {
    let now = Utc::now();
    match store {
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT device_id, not_after, revoked_at FROM device_certificates WHERE fingerprint_sha256 = $1",
            )
            .bind(fingerprint)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let Some(row) = row else {
                return Err(ApiError::Unauthorized(
                    "unrecognized client certificate".to_owned(),
                ));
            };
            let cert_dev: Uuid = row.try_get("device_id").map_err(|_| ApiError::Internal)?;
            let not_after: DateTime<Utc> =
                row.try_get("not_after").map_err(|_| ApiError::Internal)?;
            let revoked_at: Option<DateTime<Utc>> =
                row.try_get("revoked_at").map_err(|_| ApiError::Internal)?;
            if cert_dev != device_id.as_uuid() || revoked_at.is_some() || now > not_after {
                return Err(ApiError::Forbidden(
                    "client certificate is revoked, expired, or bound to another device".to_owned(),
                ));
            }
        }
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let Some(cert) = guard.certificates.get(fingerprint) else {
                return Err(ApiError::Unauthorized(
                    "unrecognized client certificate".to_owned(),
                ));
            };
            if cert.device_id != device_id
                || cert.revoked_at.is_some()
                || now > cert.not_after
                || cert.fingerprint_sha256 != fingerprint
            {
                return Err(ApiError::Forbidden(
                    "client certificate is revoked, expired, or bound to another device".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn parse_device_id(id: &str) -> Result<DeviceId, ApiError> {
    let uuid = Uuid::parse_str(id)
        .map_err(|_| ApiError::BadRequest(format!("invalid device UUID: {id}")))?;
    Ok(DeviceId::from_uuid(uuid))
}

fn serialize_enum<T: Serialize>(value: &T) -> Result<String, ApiError> {
    serde_json::to_string(value).map_err(|_| ApiError::Internal)
}

fn deserialize_enum<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T, ApiError> {
    serde_json::from_str(raw).map_err(|_| ApiError::Internal)
}

fn row_to_device_record(row: &sqlx::postgres::PgRow) -> Result<DeviceRecord, ApiError> {
    let id: Uuid = row.try_get("id").map_err(|_| ApiError::Internal)?;
    let hostname: String = row.try_get("hostname").map_err(|_| ApiError::Internal)?;
    let platform_raw: String = row.try_get("platform").map_err(|_| ApiError::Internal)?;
    let form_factor_raw: String = row.try_get("form_factor").map_err(|_| ApiError::Internal)?;
    let enrollment_raw: String = row.try_get("enrollment").map_err(|_| ApiError::Internal)?;
    let spec: sqlx::types::Json<DeviceSpec> =
        row.try_get("spec").map_err(|_| ApiError::Internal)?;
    let status: sqlx::types::Json<DeviceStatus> =
        row.try_get("status").map_err(|_| ApiError::Internal)?;

    let platform: Platform = deserialize_enum(&platform_raw)?;
    let form_factor: FormFactor = deserialize_enum(&form_factor_raw)?;
    let enrollment: EnrollmentState = deserialize_enum(&enrollment_raw)?;

    Ok(DeviceRecord {
        id: DeviceId::from_uuid(id),
        hostname,
        platform,
        form_factor,
        enrollment,
        spec: spec.0,
        status: status.0,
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
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use std::collections::BTreeMap;
    use tower::ServiceExt;
    use zorva_core::{
        AdvisorySeverity, AvailableUpdate, InstalledPackage, PackageSummary, SecurityAdvisory,
    };

    #[tokio::test]
    async fn telemetry_status_is_optional_and_does_not_control_readiness() {
        let mut state = AppState::default();
        let Json(status) = telemetry_status(State(state.clone())).await;
        assert!(!status.configured && !status.reachable && status.retention_days.is_none());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let config = telemetry::o2::O2Config::from_values(
            Some(&format!("http://{addr}")),
            Some("user"),
            Some("password"),
            Some("14"),
        )
        .unwrap()
        .unwrap();
        state.telemetry = Some(Arc::new(telemetry::o2::O2Client::new(config).unwrap()));
        let Json(status) = telemetry_status(State(state.clone())).await;
        assert!(status.configured && !status.reachable);
        assert_eq!(status.retention_days, Some(14));
        assert!(readyz(State(state)).await.is_ok());
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers aging checks and exception expiry in both device views"
    )]
    async fn device_views_recalculate_aging_check_state() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let id = DeviceId::new();
        register_test_device(&app, id, "aging-check").await;
        let DeviceStore::Memory(memory) = &state.store else {
            panic!("memory store required")
        };
        let now = Utc::now();
        let check_id = zorva_core::CheckId::parse("fixture.aging").unwrap();
        {
            let mut guard = memory.write().await;
            let record = &mut guard.devices.get_mut(&id).unwrap().record;
            record.spec.checks = vec![zorva_core::ResolvedCheck {
                check_id: check_id.clone(),
                mode: zorva_core::CheckMode::Report,
                params: BTreeMap::new(),
                auto_confirm: false,
                confirmed: false,
                opt_in_fix: false,
                settings_key: None,
                excepted_until: None,
            }];
            record.status.check_policy_fingerprint =
                Some(zorva_core::check_policy_fingerprint(&record.spec.checks).unwrap());
            record.status.check_results_complete = Some(true);
            record.status.state = zorva_core::DeviceState::Compliant;
            record.status.compliant = true;
            record.status.last_seen = now;
            record.status.check_results = vec![zorva_core::CheckResult {
                check_id: check_id.clone(),
                status: zorva_core::CheckStatus::Unknown,
                mode: zorva_core::CheckMode::Report,
                enforcement: zorva_core::EnforcementOutcome::NotAttempted,
                summary: "unavailable".to_owned(),
                details: None,
                remediation_hint: None,
                evaluated_at: now,
                duration_ms: 0,
            }];
            guard.checks.status_since.insert(
                (id, check_id.clone()),
                (
                    zorva_core::CheckStatus::Unknown,
                    zorva_core::CheckMode::Report,
                    now - chrono::Duration::hours(25),
                ),
            );
        }
        let Json(detail) = get_device(State(state.clone()), Path(id.to_string()))
            .await
            .unwrap();
        let Json(list) = list_devices(
            State(state.clone()),
            Extension(tenancy::TenantContext::default()),
            Query(DevicesQuery {
                needs_security_patches: false,
            }),
        )
        .await
        .unwrap();
        let listed = list.devices.iter().find(|device| device.id == id).unwrap();
        for status in [&detail.status, &listed.status] {
            assert_eq!(status.state, zorva_core::DeviceState::AtRisk);
            assert!(!status.compliant);
            assert_eq!(status.check_results_complete, Some(true));
        }
        {
            let mut guard = memory.write().await;
            guard
                .devices
                .get_mut(&id)
                .unwrap()
                .record
                .status
                .check_results[0]
                .status = zorva_core::CheckStatus::Fail;
            guard.exceptions.exceptions.insert(
                "temporary".to_owned(),
                zorva_core::CheckException {
                    exception_id: "temporary".to_owned(),
                    check_id,
                    scope_kind: zorva_core::ExceptionScope::Fleet,
                    scope_target_id: None,
                    reason: "temporary".to_owned(),
                    created_by: "test".to_owned(),
                    created_at: now - chrono::Duration::minutes(1),
                    expires_at: now + chrono::Duration::minutes(1),
                },
            );
        }
        let Json(active) = get_device(State(state.clone()), Path(id.to_string()))
            .await
            .unwrap();
        assert_eq!(active.status.state, zorva_core::DeviceState::Compliant);
        memory
            .write()
            .await
            .exceptions
            .exceptions
            .get_mut("temporary")
            .unwrap()
            .expires_at = now - chrono::Duration::seconds(1);
        let Json(detail) = get_device(State(state.clone()), Path(id.to_string()))
            .await
            .unwrap();
        let Json(list) = list_devices(
            State(state),
            Extension(tenancy::TenantContext::default()),
            Query(DevicesQuery {
                needs_security_patches: false,
            }),
        )
        .await
        .unwrap();
        let listed = list.devices.iter().find(|device| device.id == id).unwrap();
        for status in [&detail.status, &listed.status] {
            assert_eq!(status.state, zorva_core::DeviceState::AtRisk);
            assert!(!status.compliant);
        }
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_device_views_recalculate_aging_check_state() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let app = build_router(state.clone(), &[]);
        let id = DeviceId::new();
        let peer = register_test_device(&app, id, "aging-postgres").await;
        let now = Utc::now();
        let mut sync = build_test_sync_req(id, "aging-postgres");
        sync.status.check_results = vec![zorva_core::CheckResult {
            check_id: zorva_core::CheckId::parse("fixture.aging").unwrap(),
            status: zorva_core::CheckStatus::Unknown,
            mode: zorva_core::CheckMode::Report,
            enforcement: zorva_core::EnforcementOutcome::NotAttempted,
            summary: "unavailable".to_owned(),
            details: None,
            remediation_hint: None,
            evaluated_at: now,
            duration_ms: 0,
        }];
        assign_test_result_policy(&state, &mut sync).await;
        assert_eq!(
            test_sync(&app, peer.clone(), &sync).await.status(),
            StatusCode::OK
        );
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL required")
        };
        sqlx::query("UPDATE check_results SET status_since = $2 WHERE device_id = $1")
            .bind(id.as_uuid())
            .bind(now - chrono::Duration::hours(25))
            .execute(pool)
            .await
            .unwrap();
        let Json(detail) = get_device(State(state.clone()), Path(id.to_string()))
            .await
            .unwrap();
        let Json(list) = list_devices(
            State(state.clone()),
            Extension(tenancy::TenantContext::default()),
            Query(DevicesQuery {
                needs_security_patches: false,
            }),
        )
        .await
        .unwrap();
        let listed = list.devices.iter().find(|device| device.id == id).unwrap();
        for status in [&detail.status, &listed.status] {
            assert_eq!(status.state, zorva_core::DeviceState::AtRisk);
            assert!(!status.compliant);
            assert_eq!(status.check_results_complete, Some(true));
        }
        sync.status.check_results[0].status = zorva_core::CheckStatus::Fail;
        assert_eq!(test_sync(&app, peer, &sync).await.status(), StatusCode::OK);
        sqlx::query("INSERT INTO check_exceptions (exception_id, check_id, scope_kind, reason, created_by, created_at, expires_at) VALUES ('fixture-exception', 'fixture.aging', 'fleet', 'temporary', 'test', $1, $2)")
            .bind(now - chrono::Duration::minutes(1)).bind(now + chrono::Duration::minutes(1))
            .execute(pool).await.unwrap();
        let Json(active) = get_device(State(state.clone()), Path(id.to_string()))
            .await
            .unwrap();
        assert_eq!(active.status.state, zorva_core::DeviceState::Compliant);
        sqlx::query(
            "UPDATE check_exceptions SET expires_at = $1 WHERE exception_id = 'fixture-exception'",
        )
        .bind(now - chrono::Duration::seconds(1))
        .execute(pool)
        .await
        .unwrap();
        let Json(detail) = get_device(State(state.clone()), Path(id.to_string()))
            .await
            .unwrap();
        let Json(list) = list_devices(
            State(state.clone()),
            Extension(tenancy::TenantContext::default()),
            Query(DevicesQuery {
                needs_security_patches: false,
            }),
        )
        .await
        .unwrap();
        let listed = list.devices.iter().find(|device| device.id == id).unwrap();
        for status in [&detail.status, &listed.status] {
            assert_eq!(status.state, zorva_core::DeviceState::AtRisk);
            assert!(!status.compliant);
        }
    }

    #[tokio::test]
    async fn device_projections_mark_old_complete_snapshots_stale() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let store = state.store.clone();
        let id = DeviceId::new();
        register_test_device(&app, id, "test-device").await;
        let mut status = build_test_sync_req(id, "test-device").status;
        status.last_seen = Utc::now() - chrono::Duration::days(8);
        status.state = zorva_core::DeviceState::Compliant;
        status.compliant = true;
        status.check_results_complete = Some(true);
        let record = DeviceRecord {
            id,
            hostname: "test-device".to_owned(),
            platform: Platform::Fedora,
            form_factor: FormFactor::Desktop,
            enrollment: EnrollmentState::Enrolled,
            spec: zorva_core::DeviceSpec::default(),
            status,
        };
        let mut single = record.clone();
        project_check_freshness(&store, &mut single).await.unwrap();
        let mut batch = vec![record];
        project_check_freshness_for_many(&store, &mut batch)
            .await
            .unwrap();
        for status in [&single.status, &batch[0].status] {
            assert_eq!(status.state, zorva_core::DeviceState::Stale);
            assert!(!status.compliant);
            assert_eq!(status.check_results_complete, Some(true));
        }
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn peer_command_bounds_runtime_and_error_output() {
        let start = std::time::Instant::now();
        let error = run_peer_command(
            tokio::process::Command::new("sleep").arg("30"),
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        assert!(error.contains("timed out"));
        assert!(error.contains("unknown"));
        assert!(start.elapsed() < Duration::from_secs(5));

        let error = run_peer_command(
            tokio::process::Command::new("sh").args(["-c", "head -c 8192 /dev/zero >&2; exit 1"]),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(error.contains("output exceeded"));
        let error = run_peer_command(
            tokio::process::Command::new("sh").args(["-c", "printf 'peer failed' >&2; exit 7"]),
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(error.contains("peer failed"));
        run_peer_command(
            &mut tokio::process::Command::new("true"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires a disposable user and network namespace with ip, wg, and WireGuard"]
    async fn peer_command_adds_and_removes_a_real_wireguard_peer() {
        let parent = std::env::var_os("ZORVA_TEST_PARENT_NETNS").expect("parent netns");
        assert_ne!(
            std::path::PathBuf::from(parent),
            std::fs::read_link("/proc/self/ns/net").unwrap()
        );
        assert!(
            std::process::Command::new("ip")
                .args(["link", "add", "zv-wg-srv", "type", "wireguard"])
                .status()
                .unwrap()
                .success()
        );
        let config = PublicEnrollConfig {
            bind_addr: "127.0.0.1:8443".parse().unwrap(),
            origin: "https://enroll.example".to_owned(),
            server_public_key_b64: String::new(),
            endpoint: "127.0.0.1:51820".to_owned(),
            private_management_url: "https://100.64.0.1".to_owned(),
            private_management_ips: Vec::new(),
            wireguard_interface: Some("zv-wg-srv".to_owned()),
            tls_files: None,
        };
        let key = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
        provision_peer(&config, key, "100.64.0.2/32").await.unwrap();
        let peers = std::process::Command::new("wg")
            .args(["show", "zv-wg-srv", "peers"])
            .output()
            .unwrap();
        assert!(peers.status.success());
        assert_eq!(String::from_utf8_lossy(&peers.stdout).trim(), key);
        deprovision_peer(&config, key).await.unwrap();
        let peers = std::process::Command::new("wg")
            .args(["show", "zv-wg-srv", "peers"])
            .output()
            .unwrap();
        assert!(peers.status.success());
        assert_eq!(peers.stdout, Vec::<u8>::new());
    }

    #[test]
    fn parses_private_management_ip_reservations() {
        assert_eq!(
            parse_private_management_ips(None).unwrap(),
            Vec::<std::net::IpAddr>::new()
        );
        let addresses =
            parse_private_management_ips(Some("100.64.0.1, fd7a::2, ::ffff:100.64.0.3")).unwrap();
        assert_eq!(
            addresses,
            vec![
                "100.64.0.1".parse::<std::net::IpAddr>().unwrap(),
                "fd7a::2".parse::<std::net::IpAddr>().unwrap(),
                "100.64.0.3".parse::<std::net::IpAddr>().unwrap(),
            ]
        );
        for value in ["100.64.0.1,", "host.example", "0.0.0.0", "ff02::1"] {
            assert!(
                parse_private_management_ips(Some(value)).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn public_enrollment_config_rejects_invalid_bootstrap_settings() {
        let valid = PublicEnrollConfig {
            bind_addr: "127.0.0.1:8443".parse().unwrap(),
            origin: "https://enroll.example".to_owned(),
            server_public_key_b64: STANDARD.encode([1_u8; 32]),
            endpoint: "vpn.example:51820".to_owned(),
            private_management_url: "https://100.64.0.1".to_owned(),
            private_management_ips: Vec::new(),
            wireguard_interface: Some("wg-srv".to_owned()),
            tls_files: None,
        };
        assert!(valid.validate().is_ok());
        let mut reserved = valid.clone();
        reserved.private_management_ips =
            vec!["100.64.0.2".parse().unwrap(), "fd7a::2".parse().unwrap()];
        assert!(reserved.validate().is_ok());
        reserved.private_management_ips = vec!["10.0.0.1".parse().unwrap()];
        assert!(
            reserved
                .validate()
                .unwrap_err()
                .contains("ZORVA_PRIVATE_MANAGEMENT_IPS")
        );
        for origin in ["https://[fd7a::1]", "https://private.example"] {
            let mut config = valid.clone();
            config.private_management_url = origin.to_owned();
            assert!(config.validate().is_ok(), "{origin}");
        }
        for origin in [
            "http://enroll.example",
            "https://enroll.example/path",
            "https://user@enroll.example",
            "https://enroll.example/?query=x",
        ] {
            let mut config = valid.clone();
            config.origin = origin.to_owned();
            assert!(
                config
                    .validate()
                    .unwrap_err()
                    .contains("ZORVA_PUBLIC_ENROLL_ORIGIN")
            );
        }
        for origin in ["https://10.64.0.1", "https://[fd7a:1::1]"] {
            let mut config = valid.clone();
            config.private_management_url = origin.to_owned();
            assert!(
                config
                    .validate()
                    .unwrap_err()
                    .contains("ZORVA_PRIVATE_MANAGEMENT_URL")
            );
        }
        for key in ["invalid".to_owned(), STANDARD.encode([0_u8; 32])] {
            let mut config = valid.clone();
            config.server_public_key_b64 = key;
            assert!(
                config
                    .validate()
                    .unwrap_err()
                    .contains("ZORVA_WIREGUARD_PUBLIC_KEY")
            );
        }
        for endpoint in ["vpn.example:0", "vpn.example:51820/extra", "vpn.example"] {
            let mut config = valid.clone();
            config.endpoint = endpoint.to_owned();
            assert!(
                config
                    .validate()
                    .unwrap_err()
                    .contains("ZORVA_WIREGUARD_ENDPOINT")
            );
        }
        let mut config = valid;
        config.wireguard_interface = Some("invalid interface".to_owned());
        assert!(
            config
                .validate()
                .unwrap_err()
                .contains("ZORVA_WIREGUARD_INTERFACE")
        );
    }

    #[tokio::test]
    async fn server_rejects_invalid_public_config_before_startup() {
        let public = PublicEnrollConfig {
            bind_addr: "127.0.0.1:8443".parse().unwrap(),
            origin: "https://enroll.example".to_owned(),
            server_public_key_b64: "invalid".to_owned(),
            endpoint: "vpn.example:51820".to_owned(),
            private_management_url: "https://100.64.0.1".to_owned(),
            private_management_ips: Vec::new(),
            wireguard_interface: None,
            tls_files: None,
        };
        let config = ApiConfig {
            public_enroll: Some(public),
            ..ApiConfig::default()
        };
        let error = serve(config).await.unwrap_err().to_string();
        assert!(error.contains("ZORVA_WIREGUARD_PUBLIC_KEY"));
    }

    #[tokio::test]
    async fn openapi_route_is_mounted_and_lists_the_health_path() {
        let app = build_router(AppState::default(), &[]);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/openapi.json")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        let status = response.status();
        assert!(
            status == axum::http::StatusCode::OK || status == axum::http::StatusCode::UNAUTHORIZED,
            "unexpected status {status}"
        );
        if status == axum::http::StatusCode::OK {
            let body = axum::body::to_bytes(response.into_body(), 1_048_576)
                .await
                .expect("body");
            let text = String::from_utf8_lossy(&body);
            assert!(text.contains("\"/healthz\""), "{text}");
        }
    }

    #[test]
    fn openapi_document_lists_the_health_route() {
        let document = ApiDoc::openapi();
        assert!(document.paths.paths.contains_key("/healthz"));
        assert!(
            document
                .paths
                .paths
                .contains_key("/api/v1/protection/events/ocsf")
        );
    }

    #[test]
    fn openapi_describes_admin_cookie_for_protected_routes() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        assert_eq!(
            spec["components"]["securitySchemes"]["admin_session"]["name"],
            admin_auth::SESSION_COOKIE_NAME
        );
        assert_eq!(
            spec["components"]["securitySchemes"]["admin_session"]["in"],
            "cookie"
        );
        for (path, method) in [
            ("/api/v1/protection/events/ocsf", "get"),
            ("/api/v1/devices/{id}/protection/events", "get"),
            ("/api/v1/protection/webhook-dead-letters", "get"),
            ("/api/v1/protection/webhook-dead-letters/{id}/retry", "post"),
            ("/api/v1/enrollment-codes", "get"),
            ("/api/v1/enrollment-codes", "post"),
            ("/api/v1/enrollment-codes/{code_id}", "delete"),
        ] {
            assert_eq!(
                spec["paths"][path][method]["security"][0]["admin_session"],
                serde_json::json!([])
            );
        }
        assert!(spec["paths"]["/healthz"]["get"].get("security").is_none());
    }

    #[test]
    fn enrollment_openapi_matches_wire_fields_and_csrf_requirements() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let request = zorva_core::CreateEnrollmentCodeRequest {
            max_uses: Some(2),
            expires_in_hours: Some(24),
            default_pack_id: Some("pack".into()),
            api_url: Some("https://example.test".into()),
            prefer_public_origin: Some(true),
        };
        let response = zorva_core::EnrollmentCodeView {
            code_id: "example".into(),
            max_uses: 2,
            used_count: 0,
            default_pack_id: None,
            created_by: "admin".into(),
            created_at: Utc::now(),
            expires_at: Utc::now(),
            revoked_at: None,
            compact_code: Some("secret".into()),
        };
        for (schema, wire) in [
            (
                "CreateEnrollmentCodeSchema",
                serde_json::to_value(request).unwrap(),
            ),
            (
                "EnrollmentCodeSchema",
                serde_json::to_value(response).unwrap(),
            ),
            (
                "CodeEnrollRequestSchema",
                serde_json::to_value(zorva_core::CodeEnrollRequest {
                    device_id: zorva_core::DeviceId::new(),
                    hostname: "device".into(),
                    token: "secret".into(),
                    ca_fingerprint_sha256: None,
                })
                .unwrap(),
            ),
        ] {
            let properties = spec["components"]["schemas"][schema]["properties"]
                .as_object()
                .unwrap();
            let fields = wire.as_object().unwrap();
            assert_eq!(
                properties.keys().collect::<Vec<_>>(),
                fields.keys().collect::<Vec<_>>()
            );
        }
        let redeem = &spec["paths"]["/api/v1/enroll/code"]["post"];
        assert!(redeem.get("security").is_none());
        assert_eq!(
            redeem["responses"]["201"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/DeviceRecordSchema"
        );
        assert_eq!(
            spec["components"]["schemas"]["CodeEnrollRequestSchema"]["required"],
            serde_json::json!(["device_id", "hostname", "token"])
        );
        for (path, method) in [
            ("/api/v1/enrollment-codes", "post"),
            ("/api/v1/enrollment-codes/{code_id}", "delete"),
        ] {
            assert!(
                spec["paths"][path][method]["parameters"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|param| param["name"] == "x-csrf-token" && param["required"] == true)
            );
        }
    }

    #[test]
    fn classified_routes_are_in_openapi() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let documented: std::collections::BTreeSet<_> = spec["paths"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let classified: std::collections::BTreeSet<_> = route_classification()
            .iter()
            .map(|(path, _)| *path)
            .collect();
        assert_eq!(
            classified, documented,
            "OpenAPI paths and route classification must agree"
        );
        for (path, zone) in route_classification() {
            if *zone == RouteZone::Mixed {
                let operations = spec["paths"][*path].as_object().unwrap();
                for scheme in ["admin_session", "device_certificate"] {
                    assert!(
                        operations.values().any(|operation| operation["security"]
                            .as_array()
                            .is_some_and(|alternatives| alternatives
                                .iter()
                                .any(|entry| entry.get(scheme).is_some()))),
                        "mixed route {path} lacks {scheme}"
                    );
                }
            }
            if *zone != RouteZone::Admin {
                continue;
            }
            for method in ["get", "post", "put", "patch", "delete"] {
                let Some(operation) = spec["paths"][*path].get(method) else {
                    continue;
                };
                assert!(
                    operation["security"]
                        .as_array()
                        .is_some_and(|alternatives| alternatives
                            .iter()
                            .any(|entry| entry.get("admin_session").is_some())),
                    "admin route {method} {path} has no session requirement in OpenAPI"
                );
            }
        }
    }

    #[tokio::test]
    async fn documented_admin_methods_require_a_session() {
        let app = build_router(AppState::default(), &[]);
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for (path, item) in spec["paths"].as_object().unwrap() {
            let mut uri = String::new();
            let mut parameter = false;
            for ch in path.chars() {
                match ch {
                    '{' => {
                        parameter = true;
                        uri.push_str("00000000-0000-4000-8000-000000000001");
                    }
                    '}' => parameter = false,
                    _ if !parameter => uri.push(ch),
                    _ => {}
                }
            }
            for method in ["get", "post", "put", "patch", "delete"] {
                let Some(operation) = item.get(method) else {
                    continue;
                };
                let admin = operation["security"]
                    .as_array()
                    .is_some_and(|alternatives| {
                        alternatives
                            .iter()
                            .any(|entry| entry.get("admin_session").is_some())
                    });
                if !admin {
                    continue;
                }
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(method.to_ascii_uppercase().as_str())
                            .uri(&uri)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::UNAUTHORIZED,
                    "{method} {path}"
                );
            }
        }
    }

    #[tokio::test]
    async fn viewer_cannot_mutate_documented_admin_routes() {
        let state = AppState::default();
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let app = build_router(state, &[]);
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for (path, zone) in route_classification() {
            if *zone != RouteZone::Admin {
                continue;
            }
            let mut uri = String::new();
            let mut parameter = false;
            for ch in path.chars() {
                match ch {
                    '{' => {
                        parameter = true;
                        uri.push_str("00000000-0000-4000-8000-000000000001");
                    }
                    '}' => parameter = false,
                    _ if !parameter => uri.push(ch),
                    _ => {}
                }
            }
            for method in ["post", "put", "patch", "delete"] {
                if spec["paths"][*path].get(method).is_none() {
                    continue;
                }
                if method == "post"
                    && matches!(
                        *path,
                        "/api/v1/auth/logout"
                            | "/api/v1/auth/passkey/register/start"
                            | "/api/v1/auth/passkey/register/finish"
                    )
                {
                    continue;
                }
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method(method.to_ascii_uppercase().as_str())
                            .uri(&uri)
                            .header(header::COOKIE, &cookie)
                            .header("x-csrf-token", &csrf)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
                assert_eq!(
                    response.headers().get(header::CONTENT_TYPE),
                    Some(&HeaderValue::from_static("application/problem+json")),
                    "{method} {path}"
                );
            }
        }
    }

    #[tokio::test]
    async fn viewer_can_log_out_only_with_valid_csrf() {
        let state = AppState::default();
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let app = build_router(state, &[]);
        for token in [None, Some("wrong-token")] {
            let mut request = Request::builder()
                .method("POST")
                .uri("/api/v1/auth/logout")
                .header(header::COOKIE, &cookie);
            if let Some(token) = token {
                request = request.header("x-csrf-token", token);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/logout")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn logout_reports_postgres_storage_failure() {
        // Reserve a loopback port but do not answer PostgreSQL's handshake.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(250))
            .connect_lazy(&format!("postgres://test:test@{address}/test"))
            .unwrap();
        let state = AppState {
            store: DeviceStore::Postgres(pool),
            ..AppState::default()
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_static("mdm_session=test"));
        let now = Utc::now();
        let session = zorva_core::AdminSessionInfo {
            user: zorva_core::AdminUser {
                id: Uuid::new_v4(),
                email: "viewer@example.invalid".into(),
                display_name: "Viewer".into(),
                role: zorva_core::AdminRole::Viewer,
                created_at: now,
            },
            csrf_token: "test".into(),
            expires_at: now,
        };
        let result = admin_auth::logout(State(state), headers, Extension(session)).await;
        assert!(matches!(result, Err(ApiError::Internal)));
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn session_renewal_requires_a_successful_database_update() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let (cookie, _) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let DeviceStore::Postgres(pool) = &state.store else {
            unreachable!()
        };
        sqlx::query("CREATE FUNCTION test_reject_session_renewal() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test renewal failure'; END $$")
            .execute(pool).await.unwrap();
        sqlx::query("CREATE TRIGGER test_reject_session_renewal BEFORE UPDATE ON admin_sessions FOR EACH ROW EXECUTE FUNCTION test_reject_session_renewal()")
            .execute(pool).await.unwrap();
        let app = build_router(state.clone(), &[]);
        let request = || {
            Request::builder()
                .uri("/api/v1/auth/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap()
        };
        let failed = app.clone().oneshot(request()).await.unwrap().status();
        sqlx::query("DROP TRIGGER test_reject_session_renewal ON admin_sessions")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION test_reject_session_renewal()")
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(failed, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            app.oneshot(request()).await.unwrap().status(),
            StatusCode::OK
        );
    }

    async fn check_duplicate_sign_in_key_registration(state: AppState) {
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let app = build_router(state.clone(), &[]);
        for path in [
            "/api/v1/auth/passkey/register/start",
            "/api/v1/auth/passkey/register/finish",
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        let original = zorva_core::DeviceIdentityKey::generate(false).unwrap();
        let duplicate = zorva_core::DeviceIdentityKey::generate(false).unwrap();
        let credential_id = format!("test-{}", Uuid::new_v4());
        for (key, expected) in [
            (&original, StatusCode::CREATED),
            (&duplicate, StatusCode::BAD_REQUEST),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/passkey/register/start")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let challenge: zorva_core::PasskeyChallengeResponse = serde_json::from_slice(
                &axum::body::to_bytes(response.into_body(), 16 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();
            let request = zorva_core::PasskeyRegisterFinishRequest {
                challenge_id: challenge.challenge_id,
                credential_id: credential_id.clone(),
                public_key_b64: key.public_key_b64(),
                label: "test".into(),
                signature_b64: key.sign_b64(challenge.challenge_b64.as_bytes()),
            };
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/passkey/register/finish")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(serde_json::to_vec(&request).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
        let saved_key = match &state.store {
            DeviceStore::Memory(store) => store.read().await.admin_auth.passkeys[&credential_id]
                .record
                .public_key_b64
                .clone(),
            DeviceStore::Postgres(pool) => sqlx::query_scalar::<_, String>(
                "SELECT public_key_b64 FROM admin_passkeys WHERE credential_id = $1",
            )
            .bind(&credential_id)
            .fetch_one(pool)
            .await
            .unwrap(),
        };
        assert_eq!(saved_key, original.public_key_b64());
        let audits = match &state.store {
            DeviceStore::Memory(mem) => mem.read().await.admin_auth.audit_events.iter().filter(|event| event.action == "passkey_register" && event.outcome == "success").count(),
            DeviceStore::Postgres(pool) => usize::try_from(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM admin_audit_events WHERE action = 'passkey_register' AND outcome = 'success'").fetch_one(pool).await.unwrap()).unwrap(),
        };
        assert_eq!(audits, 1);
    }

    #[tokio::test]
    async fn duplicate_sign_in_key_registration_preserves_original() {
        check_duplicate_sign_in_key_registration(AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_duplicate_sign_in_key_registration_preserves_original() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        check_duplicate_sign_in_key_registration(state).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_sign_in_key_registration_rolls_back_when_audit_fails() {
        async fn register(
            app: &Router,
            cookie: &str,
            csrf: &str,
            key: &zorva_core::DeviceIdentityKey,
        ) -> StatusCode {
            let start = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/passkey/register/start")
                        .header(header::COOKIE, cookie)
                        .header("x-csrf-token", csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(start.status(), StatusCode::OK);
            let challenge: zorva_core::PasskeyChallengeResponse = serde_json::from_slice(
                &axum::body::to_bytes(start.into_body(), 16 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();
            let finish = zorva_core::PasskeyRegisterFinishRequest {
                challenge_id: challenge.challenge_id,
                credential_id: "audit-fixture".into(),
                public_key_b64: key.public_key_b64(),
                label: "test".into(),
                signature_b64: key.sign_b64(challenge.challenge_b64.as_bytes()),
            };
            app.clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/passkey/register/finish")
                        .header(header::COOKIE, cookie)
                        .header("x-csrf-token", csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(serde_json::to_vec(&finish).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("expected PostgreSQL")
        };
        sqlx::query("CREATE FUNCTION test_reject_key_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'passkey_register' THEN RAISE EXCEPTION 'fixture'; END IF; RETURN NEW; END $$").execute(pool).await.unwrap();
        sqlx::query("CREATE TRIGGER test_reject_key_audit BEFORE INSERT ON admin_audit_events FOR EACH ROW EXECUTE FUNCTION test_reject_key_audit()")
            .execute(pool).await.unwrap();
        let app = build_router(state.clone(), &[]);
        let key = zorva_core::DeviceIdentityKey::generate(false).unwrap();
        assert_eq!(
            register(&app, &cookie, &csrf, &key).await,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let keys: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM admin_passkeys WHERE credential_id = 'audit-fixture'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(keys, 0);
        sqlx::query("DROP TRIGGER test_reject_key_audit ON admin_audit_events")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION test_reject_key_audit()")
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(
            register(&app, &cookie, &csrf, &key).await,
            StatusCode::CREATED
        );
        let audits: i64 = sqlx::query_scalar("SELECT count(*) FROM admin_audit_events WHERE action = 'passkey_register' AND outcome = 'success'").fetch_one(pool).await.unwrap();
        assert_eq!(audits, 1);
    }

    #[tokio::test]
    async fn openapi_methods_match_router_allow_headers() {
        let state = AppState::default();
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Admin).await;
        let app = build_router(state, &[]);
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for (path, operations) in spec["paths"].as_object().unwrap() {
            let mut uri = String::new();
            let mut parameter = false;
            for ch in path.chars() {
                match ch {
                    '{' => {
                        parameter = true;
                        uri.push_str("00000000-0000-4000-8000-000000000001");
                    }
                    '}' => parameter = false,
                    _ if !parameter => uri.push(ch),
                    _ => {}
                }
            }
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("TRACE")
                        .uri(&uri)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "route {path}"
            );
            let actual: std::collections::BTreeSet<_> = response
                .headers()
                .get(header::ALLOW)
                .expect("405 response has Allow header")
                .to_str()
                .unwrap()
                .split(',')
                .map(str::trim)
                .filter(|method| *method != "HEAD")
                .map(str::to_ascii_lowercase)
                .collect();
            let expected: std::collections::BTreeSet<_> = operations
                .as_object()
                .unwrap()
                .keys()
                .filter(|key| {
                    matches!(
                        key.as_str(),
                        "get" | "post" | "put" | "delete" | "patch" | "options" | "trace"
                    )
                })
                .cloned()
                .collect();
            assert_eq!(actual, expected, "methods for {path}");
        }
    }

    #[test]
    fn authentication_openapi_matches_wire_types_and_access() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let bootstrap = zorva_core::BootstrapCompleteRequest {
            token: "token".into(),
            email: "owner@example.test".into(),
            display_name: "Owner".into(),
            credential_id: "id".into(),
            public_key_b64: "key".into(),
            label: None,
        };
        let challenge = zorva_core::PasskeyChallengeResponse {
            challenge_id: "id".into(),
            challenge_b64: "challenge".into(),
            rp_id: "rp".into(),
            expires_at: Utc::now(),
        };
        let registration = zorva_core::PasskeyRegisterFinishRequest {
            challenge_id: "id".into(),
            credential_id: "key".into(),
            public_key_b64: "public".into(),
            label: "label".into(),
            signature_b64: "signature".into(),
        };
        for (schema, wire) in [
            (
                "BootstrapCompleteSchema",
                serde_json::to_value(bootstrap).unwrap(),
            ),
            (
                "PasskeyChallengeSchema",
                serde_json::to_value(challenge).unwrap(),
            ),
            (
                "PasskeyRegisterFinishSchema",
                serde_json::to_value(registration).unwrap(),
            ),
            (
                "OidcLoginStartSchema",
                serde_json::json!({"authorize_url":"url","state":"state"}),
            ),
        ] {
            assert_eq!(
                spec["components"]["schemas"][schema]["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        for path in [
            "/api/v1/auth/passkey/register/start",
            "/api/v1/auth/passkey/register/finish",
        ] {
            let operation = &spec["paths"][path]["post"];
            assert_eq!(
                operation["security"][0]["admin_session"],
                serde_json::json!([])
            );
            assert!(
                operation["parameters"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|param| param["name"] == "x-csrf-token" && param["required"] == true)
            );
        }
        for (path, method, status) in [
            ("/api/v1/auth/bootstrap", "post", "201"),
            ("/api/v1/auth/passkey/login/finish", "post", "200"),
            ("/api/v1/auth/oidc/callback", "get", "200"),
        ] {
            let operation = &spec["paths"][path][method];
            assert!(operation.get("security").is_none());
            assert!(
                operation["responses"][status]["headers"]
                    .get("Set-Cookie")
                    .is_some()
            );
        }
        let params = spec["paths"]["/api/v1/auth/oidc/callback"]["get"]["parameters"]
            .as_array()
            .unwrap();
        for name in ["code", "state", "__Host-zorva_oidc_state"] {
            assert!(
                params
                    .iter()
                    .any(|param| param["name"] == name && param["required"] == true)
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "checks related mesh wire types and authentication"
    )]
    fn mesh_device_openapi_matches_wire_types_and_access() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let device_id = DeviceId::new();
        let now = Utc::now();
        let node = zorva_core::MeshNodeConfig {
            device_id,
            ipv4_cgnat: "100.64.0.1".parse().unwrap(),
            ipv6_ula: None,
            wireguard_pubkey: "key".into(),
            endpoints: vec![],
            advertised_subnets: vec![],
            magic_dns_label: "node".into(),
        };
        let registration = zorva_core::MeshRegisterRequest {
            device_id,
            wireguard_pubkey: "key".into(),
            endpoints: vec![],
            advertised_subnets: vec![],
            magic_dns_label: None,
        };
        let dns = zorva_core::DnsRecord {
            fqdn: "node.mesh.internal".into(),
            ipv4: node.ipv4_cgnat,
            ipv6: None,
        };
        let rule = zorva_core::CompiledPacketRule {
            grant_id: "grant".into(),
            destination: "100.64.0.1/32".into(),
            ports: vec![],
        };
        let ingress = zorva_core::MeshIngressRule {
            source: "100.64.0.2".parse().unwrap(),
            ports: vec![],
        };
        let payload = zorva_core::NetworkMapPayload {
            self_node: node,
            peers: vec![],
            dns_records: vec![dns.clone()],
            packet_rules: vec![rule.clone()],
            ingress_rules: vec![ingress.clone()],
            compiled_at: now,
        };
        let signed = zorva_core::SignedNetworkMap {
            payload: payload.clone(),
            key_id: "key".into(),
            signature_b64: "signature".into(),
        };
        let cert_request = zorva_core::MeshCertRequest {
            device_id,
            fqdn: "node.mesh.internal".into(),
            public_key_b64: "key".into(),
            ttl_hours: None,
        };
        let cert = zorva_core::MeshCertResponse {
            cert_id: "cert".into(),
            device_id,
            fqdn: "node.mesh.internal".into(),
            cert_pem: "pem".into(),
            ca_pem: "ca".into(),
            expires_at: now,
        };
        let ticket = zorva_core::relay::RelayTicket {
            token: "ticket".into(),
            expires_at: 42,
        };
        for (schema, wire) in [
            (
                "MeshRegisterRequestSchema",
                serde_json::to_value(registration).unwrap(),
            ),
            ("MeshDnsRecordSchema", serde_json::to_value(dns).unwrap()),
            ("MeshPacketRuleSchema", serde_json::to_value(rule).unwrap()),
            (
                "MeshIngressRuleSchema",
                serde_json::to_value(ingress).unwrap(),
            ),
            (
                "NetworkMapPayloadSchema",
                serde_json::to_value(payload).unwrap(),
            ),
            (
                "SignedNetworkMapSchema",
                serde_json::to_value(signed).unwrap(),
            ),
            (
                "MeshCertRequestSchema",
                serde_json::to_value(cert_request).unwrap(),
            ),
            (
                "MeshCertResponseSchema",
                serde_json::to_value(cert).unwrap(),
            ),
            ("RelayTicketSchema", serde_json::to_value(ticket).unwrap()),
        ] {
            assert_eq!(
                spec["components"]["schemas"][schema]["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        for (path, method) in [
            ("/api/v1/mesh/register", "post"),
            ("/api/v1/mesh/map/{id}", "get"),
            ("/api/v1/mesh/relay-ticket/{id}", "post"),
            ("/api/v1/mesh/certs", "post"),
        ] {
            assert_eq!(
                spec["paths"][path][method]["security"][0]["device_certificate"],
                serde_json::json!([])
            );
        }
        assert_eq!(
            spec["paths"]["/api/v1/mesh/certs"]["get"]["security"][0]["admin_session"],
            serde_json::json!([])
        );
        assert!(
            spec["paths"]["/api/v1/mesh/relay-ticket/{id}"]["post"]["responses"]["200"]["headers"]
                .get("Cache-Control")
                .is_some()
        );
    }

    #[test]
    fn lifecycle_openapi_matches_wire_types_and_access() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let device_id = DeviceId::new();
        let now = Utc::now();
        let issue = UnenrollTokenIssueRequest {
            ttl_secs: Some(300),
        };
        let token = UnenrollTokenResponse {
            device_id,
            token: "example".into(),
            expires_at: now,
        };
        let verify = UnenrollVerifyRequest {
            token: "example".into(),
        };
        let verified = UnenrollVerifyResponse {
            device_id,
            enrollment: EnrollmentState::Revoked,
            unenrolled_at: now,
        };
        let revoke = RevokeDeviceResponse {
            device_id,
            enrollment: EnrollmentState::Revoked,
            revoked_at: now,
        };
        let event = TamperEvent {
            id: uuid::Uuid::new_v4(),
            kind: TamperEventKind::InvalidUnenrollToken,
            detail: "invalid".into(),
            occurred_at: now,
        };
        let wrapper = TamperEventsResponse {
            events: vec![event.clone()],
        };
        for (schema, wire) in [
            (
                "UnenrollTokenIssueSchema",
                serde_json::to_value(issue).unwrap(),
            ),
            (
                "UnenrollTokenResponseSchema",
                serde_json::to_value(token).unwrap(),
            ),
            (
                "UnenrollVerifyRequestSchema",
                serde_json::to_value(verify).unwrap(),
            ),
            (
                "UnenrollVerifyResponseSchema",
                serde_json::to_value(verified).unwrap(),
            ),
            (
                "RevokeDeviceResponseSchema",
                serde_json::to_value(revoke).unwrap(),
            ),
            ("TamperEventSchema", serde_json::to_value(event).unwrap()),
            (
                "TamperEventsResponseSchema",
                serde_json::to_value(wrapper).unwrap(),
            ),
        ] {
            assert_eq!(
                spec["components"]["schemas"][schema]["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        let issue = &spec["paths"]["/api/v1/devices/{id}/unenroll-token"]["post"];
        assert_eq!(issue["security"][0]["admin_session"], serde_json::json!([]));
        assert_ne!(issue["requestBody"]["required"], true);
        assert!(
            issue["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|param| param["name"] == "x-csrf-token" && param["required"] == true)
        );
        assert!(
            spec["paths"]["/api/v1/devices/{id}/unenroll"]["post"]
                .get("security")
                .is_none()
        );
        assert_eq!(
            spec["paths"]["/api/v1/devices/{id}/revoke"]["post"]["security"][0]["admin_session"],
            serde_json::json!([])
        );
        assert_eq!(
            spec["components"]["schemas"]["TamperEventKindSchema"]["enum"],
            serde_json::json!([
                "invalid-unenroll-token",
                "expired-unenroll-token",
                "unauthorized-unenroll-attempt",
                "policy-bundle-tampered"
            ])
        );
    }

    #[test]
    fn recovery_key_openapi_matches_wire_types_and_access() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let now = Utc::now();
        let device_id = DeviceId::new();
        let escrow_request = EscrowRecoveryKeyRequest {
            key_id: "key".into(),
            volume_path: "/dev/test".into(),
            backend: EncryptionBackend::Luks2,
            recovery_key: "test".into(),
        };
        let escrow_response = EscrowRecoveryKeyResponse {
            escrow_id: "escrow".into(),
            device_id,
            key_id: "key".into(),
            volume_path: "/dev/test".into(),
            backend: EncryptionBackend::Luks2,
            created_at: now,
        };
        let reveal_request = RevealRecoveryKeyRequest {
            actor: "legacy".into(),
            reason: "incident".into(),
        };
        let reveal_response = RevealRecoveryKeyResponse {
            escrow_id: "escrow".into(),
            device_id,
            key_id: "key".into(),
            recovery_key: "test".into(),
            revealed_at: now,
        };
        let audit = RecoveryKeyAuditEvent {
            event_id: "event".into(),
            escrow_id: "escrow".into(),
            device_id,
            actor: "admin".into(),
            reason: "incident".into(),
            revealed_at: now,
        };
        for (schema, wire) in [
            (
                "EscrowRecoveryKeyRequestSchema",
                serde_json::to_value(escrow_request).unwrap(),
            ),
            (
                "EscrowRecoveryKeyResponseSchema",
                serde_json::to_value(escrow_response).unwrap(),
            ),
            (
                "RevealRecoveryKeyRequestSchema",
                serde_json::to_value(reveal_request).unwrap(),
            ),
            (
                "RevealRecoveryKeyResponseSchema",
                serde_json::to_value(reveal_response).unwrap(),
            ),
            (
                "RecoveryKeyAuditEventSchema",
                serde_json::to_value(audit).unwrap(),
            ),
        ] {
            assert_eq!(
                spec["components"]["schemas"][schema]["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        for (path, method) in [
            ("/api/v1/devices/{id}/recovery-keys", "post"),
            (
                "/api/v1/devices/{id}/recovery-keys/{escrow_id}/reveal",
                "post",
            ),
            ("/api/v1/devices/{id}/recovery-keys/audit", "get"),
        ] {
            let operation = &spec["paths"][path][method];
            assert_eq!(
                operation["security"][0]["admin_session"],
                serde_json::json!([])
            );
            if method == "post" {
                assert!(
                    operation["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|param| param["name"] == "x-csrf-token" && param["required"] == true)
                );
            }
        }
        assert_eq!(
            spec["components"]["schemas"]["RevealRecoveryKeyResponseSchema"]["properties"]["recovery_key"]
                ["format"],
            "password"
        );
    }

    #[test]
    fn command_openapi_matches_wire_fields_and_authentication() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let request: zorva_core::EnqueueCommandRequest =
            serde_json::from_value(serde_json::json!({"kind":"rerun_checks"})).unwrap();
        let result: zorva_core::CommandExecutionResultRequest =
            serde_json::from_value(serde_json::json!({"lifecycle":"running"})).unwrap();
        let assertion: zorva_core::PasskeyAssertionRequest = serde_json::from_value(serde_json::json!({
            "challenge_id":"challenge", "credential_id":"credential", "signature_b64":"signature"
        })).unwrap();
        for (schema, wire) in [
            (
                "EnqueueCommandSchema",
                serde_json::to_value(request).unwrap(),
            ),
            (
                "CommandExecutionResultSchema",
                serde_json::to_value(result).unwrap(),
            ),
            (
                "PasskeyAssertionSchema",
                serde_json::to_value(assertion).unwrap(),
            ),
        ] {
            assert_eq!(
                spec["components"]["schemas"][schema]["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        assert_eq!(
            spec["components"]["schemas"]["CommandResultLifecycleSchema"]["enum"],
            serde_json::json!(["running", "succeeded", "failed", "expired"])
        );
        let commands = &spec["paths"]["/api/v1/devices/{id}/commands"];
        assert_eq!(
            commands["get"]["security"][0]["admin_session"],
            serde_json::json!([])
        );
        assert_eq!(
            commands["post"]["security"][0]["admin_session"],
            serde_json::json!([])
        );
        assert!(
            commands["post"]["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|param| param["name"] == "x-csrf-token" && param["required"] == true)
        );
        assert_eq!(
            spec["paths"]["/api/v1/devices/{id}/commands/{cmd_id}/result"]["post"]["security"][0]["device_certificate"],
            serde_json::json!([])
        );
    }

    #[test]
    fn admin_session_and_users_openapi_match_wire_types_and_access() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let now = Utc::now();
        let user = zorva_core::AdminUser {
            id: uuid::Uuid::new_v4(),
            email: "owner@example.test".into(),
            display_name: "Owner".into(),
            role: zorva_core::AdminRole::Owner,
            created_at: now,
        };
        let session = zorva_core::AdminSessionInfo {
            user: user.clone(),
            csrf_token: "token".into(),
            expires_at: now,
        };
        let audit = zorva_core::AdminAuditEvent {
            event_id: "event".into(),
            actor: None,
            action: "logout".into(),
            outcome: "success".into(),
            detail: "done".into(),
            occurred_at: now,
        };
        let role = zorva_core::AdminRoleUpdateRequest {
            role: zorva_core::AdminRole::Viewer,
        };
        for (schema, wire) in [
            ("AdminUserSchema", serde_json::to_value(user).unwrap()),
            ("AdminSessionSchema", serde_json::to_value(session).unwrap()),
            (
                "AdminAuditEventSchema",
                serde_json::to_value(audit).unwrap(),
            ),
            ("AdminRoleUpdateSchema", serde_json::to_value(role).unwrap()),
        ] {
            assert_eq!(
                spec["components"]["schemas"][schema]["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        assert_eq!(
            spec["components"]["schemas"]["AdminRoleSchema"]["enum"],
            serde_json::json!(["owner", "admin", "viewer"])
        );
        for (path, method) in [
            ("/api/v1/auth/me", "get"),
            ("/api/v1/auth/logout", "post"),
            ("/api/v1/admin/users", "get"),
            ("/api/v1/admin/users/{id}/role", "post"),
            ("/api/v1/admin/audit", "get"),
        ] {
            let operation = &spec["paths"][path][method];
            assert_eq!(
                operation["security"][0]["admin_session"],
                serde_json::json!([])
            );
            if method == "post" {
                assert!(
                    operation["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|param| param["name"] == "x-csrf-token" && param["required"] == true)
                );
            }
        }
    }

    #[test]
    fn isolation_openapi_matches_wire_types_and_admin_access() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let request: zorva_core::HostIsolationRequest =
            serde_json::from_value(serde_json::json!({"reason": "incident"})).unwrap();
        let response = zorva_core::FirewallIsolationState::default();
        for (schema, wire) in [
            (
                "HostIsolationRequestSchema",
                serde_json::to_value(request).unwrap(),
            ),
            (
                "SyncIsolationSchema",
                serde_json::to_value(response).unwrap(),
            ),
        ] {
            assert_eq!(
                spec["components"]["schemas"][schema]["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        assert_eq!(
            spec["components"]["schemas"]["HostIsolationRequestSchema"]["required"],
            serde_json::json!(["reason"])
        );
        for path in [
            "/api/v1/devices/{id}/isolate",
            "/api/v1/devices/{id}/isolate/release",
        ] {
            let operation = &spec["paths"][path]["post"];
            assert_eq!(
                operation["security"][0]["admin_session"],
                serde_json::json!([])
            );
            assert!(
                operation["parameters"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|param| param["name"] == "x-csrf-token" && param["required"] == true)
            );
            assert!(
                operation["responses"]["200"]["description"]
                    .as_str()
                    .unwrap()
                    .contains("not confirmed")
            );
        }
    }

    #[test]
    fn mesh_node_openapi_matches_wire_type_and_admin_access() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let node: zorva_core::MeshNodeConfig = serde_json::from_value(serde_json::json!({
            "device_id": "00000000-0000-0000-0000-000000000001",
            "ipv4_cgnat": "100.64.0.1", "wireguard_pubkey": "example", "magic_dns_label": "node"
        }))
        .unwrap();
        let wire = serde_json::to_value(node).unwrap();
        let schema = &spec["components"]["schemas"]["MeshNodeConfigSchema"];
        assert_eq!(
            schema["properties"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            wire.as_object().unwrap().keys().collect::<Vec<_>>()
        );
        assert_eq!(
            schema["required"],
            serde_json::json!([
                "device_id",
                "ipv4_cgnat",
                "wireguard_pubkey",
                "magic_dns_label"
            ])
        );
        for (path, method) in [
            ("/api/v1/mesh/nodes", "get"),
            ("/api/v1/mesh/nodes/{id}/approve-routes", "post"),
        ] {
            let operation = &spec["paths"][path][method];
            assert_eq!(
                operation["security"][0]["admin_session"],
                serde_json::json!([])
            );
            if method == "post" {
                assert!(
                    operation["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|param| param["name"] == "x-csrf-token" && param["required"] == true)
                );
                assert!(
                    operation["responses"]["404"]["description"]
                        .as_str()
                        .unwrap()
                        .contains("PostgreSQL")
                );
            }
        }
    }

    #[test]
    fn mesh_resource_and_grant_openapi_match_wire_types_and_access() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let resource: zorva_core::PrivateResource = serde_json::from_value(serde_json::json!({
            "resource_id": "db", "name": "Database", "kind": "subnet_cidr", "target": "10.0.0.0/24"
        }))
        .unwrap();
        let grant: zorva_core::AccessGrant = serde_json::from_value(serde_json::json!({
            "grant_id": "g1", "name": "Database access"
        }))
        .unwrap();
        for (schema, wire) in [
            (
                "PrivateResourceSchema",
                serde_json::to_value(resource).unwrap(),
            ),
            ("AccessGrantSchema", serde_json::to_value(&grant).unwrap()),
            (
                "PosturePredicateSchema",
                serde_json::to_value(&grant.posture).unwrap(),
            ),
        ] {
            let properties = spec["components"]["schemas"][schema]["properties"]
                .as_object()
                .unwrap();
            assert_eq!(
                properties.keys().collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        assert_eq!(
            spec["components"]["schemas"]["AccessGrantSchema"]["required"],
            serde_json::json!(["grant_id", "name"])
        );
        assert_eq!(
            spec["components"]["schemas"]["PrivateResourceKindSchema"]["enum"],
            serde_json::json!(["node", "subnet_cidr", "dns_alias"])
        );
        assert_eq!(
            spec["components"]["schemas"]["RequiredMeshStateSchema"]["enum"],
            serde_json::json!(["compliant", "at_risk"])
        );
        assert!(
            spec["components"]["schemas"]["PosturePredicateSchema"]
                .get("required")
                .is_none()
        );
        for (path, method) in [
            ("/api/v1/mesh/resources", "get"),
            ("/api/v1/mesh/resources", "post"),
            ("/api/v1/mesh/resources/{id}", "delete"),
            ("/api/v1/mesh/grants", "get"),
            ("/api/v1/mesh/grants", "post"),
            ("/api/v1/mesh/grants/{id}", "delete"),
        ] {
            let operation = &spec["paths"][path][method];
            assert_eq!(
                operation["security"][0]["admin_session"],
                serde_json::json!([])
            );
            if method != "get" {
                assert!(
                    operation["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|param| param["name"] == "x-csrf-token" && param["required"] == true)
                );
            }
        }
    }

    #[test]
    fn device_certificate_openapi_matches_wire_fields_and_authentication() {
        use serde_json::json;
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let device_id = "00000000-0000-0000-0000-000000000001";
        let csr = json!({"device_id": device_id, "public_key_b64": "key", "tpm_backed": false, "signature_b64": "signature"});
        let certificate = json!({"serial_hex": "01", "fingerprint_sha256": "fingerprint", "cert_pem": "cert", "ca_cert_pem": "ca", "not_before": "2026-01-01T00:00:00Z", "not_after": "2026-01-02T00:00:00Z"});
        let bootstrap = json!({"payload": {"device_id": device_id, "device_public_key_b64": "key", "address": "100.64.0.2/32", "server_public_key_b64": "server", "endpoint": "example.test:51820", "private_management_url": "https://example.test", "issued_at": "2026-01-01T00:00:00Z"}, "key_id": "key", "signature_b64": "signature"});
        let request = json!({"hostname": "host", "platform": "fedora", "form_factor": "desktop", "csr": csr, "wireguard_pubkey_b64": "key", "wireguard_key_signature_b64": "signature"});
        let response = json!({"enrollment": "enrolled", "certificate": certificate, "wireguard_bootstrap": bootstrap});
        let request = serde_json::to_value(
            serde_json::from_value::<zorva_core::CsrEnrollRequest>(request).unwrap(),
        )
        .unwrap();
        let response = serde_json::to_value(
            serde_json::from_value::<zorva_core::CsrEnrollResponse>(response).unwrap(),
        )
        .unwrap();
        let renew_request =
            json!({"current_fingerprint_sha256": "fingerprint", "csr": request["csr"]});
        let renew_response =
            json!({"enrollment": "enrolled", "certificate": response["certificate"]});
        let renew_request = serde_json::to_value(
            serde_json::from_value::<zorva_core::CertRenewRequest>(renew_request).unwrap(),
        )
        .unwrap();
        let renew_response = serde_json::to_value(
            serde_json::from_value::<zorva_core::CertRenewResponse>(renew_response).unwrap(),
        )
        .unwrap();
        for (schema, wire) in [
            ("CsrEnrollRequestSchema", &request),
            ("DeviceCsrSchema", &request["csr"]),
            ("CsrEnrollResponseSchema", &response),
            ("ClientCertBundleSchema", &response["certificate"]),
            (
                "SignedWireGuardBootstrapSchema",
                &response["wireguard_bootstrap"],
            ),
            (
                "WireGuardBootstrapSchema",
                &response["wireguard_bootstrap"]["payload"],
            ),
            ("CertRenewRequestSchema", &renew_request),
            ("CertRenewResponseSchema", &renew_response),
        ] {
            let properties = spec["components"]["schemas"][schema]["properties"]
                .as_object()
                .unwrap();
            assert_eq!(
                properties.keys().collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>(),
                "{schema}"
            );
        }
        assert_eq!(
            spec["components"]["securitySchemes"]["device_certificate"]["type"],
            "mutualTLS"
        );
        assert_eq!(
            spec["paths"]["/api/v1/enroll/renew"]["post"]["security"][0]["device_certificate"],
            json!([])
        );
        assert!(
            spec["paths"]["/api/v1/enroll/csr"]["post"]
                .get("security")
                .is_none()
        );
    }

    #[test]
    fn protection_event_and_policy_key_openapi_match_wire_fields() {
        use serde_json::json;
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let node = json!({"pid": 123, "ppid": 1, "uid": 1000, "comm": "example", "exe": "/usr/bin/example", "cmdline": "example", "sha256": "abcd", "started_at": "2026-01-01T00:00:00Z"});
        let event = json!({"id": "00000000-0000-0000-0000-000000000001", "kind": "execution_blocked", "severity": "high", "summary": "sample", "target": "/tmp/sample", "rule_name": "rule", "occurred_at": "2026-01-01T00:00:00Z", "process": {"process": node, "ancestors": [], "lineage": "example", "lineage_complete": true}, "mitre_techniques": ["T1204"], "execution_outcome": "audited", "file_sha256": "ab".repeat(32), "network_src_ip": "192.0.2.20"});
        let event = serde_json::to_value(
            serde_json::from_value::<zorva_core::ProtectionEvent>(event).unwrap(),
        )
        .unwrap();
        let keys = serde_json::to_value(PolicyKeysResponse {
            keys: vec![zorva_core::TrustedPolicyKey {
                key_id: "key".into(),
                public_key_b64: "pubkey".into(),
            }],
        })
        .unwrap();
        for (schema, wire) in [
            ("ProtectionEventSchema", &event),
            ("ProcessContextSchema", &event["process"]),
            ("ProcessNodeSchema", &event["process"]["process"]),
            ("PolicyKeysSchema", &keys),
            ("TrustedPolicyKeySchema", &keys["keys"][0]),
        ] {
            let properties = spec["components"]["schemas"][schema]["properties"]
                .as_object()
                .unwrap();
            assert_eq!(
                properties.keys().collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>(),
                "{schema}"
            );
        }
        assert!(
            spec["paths"]["/api/v1/policy-keys"]["get"]
                .get("security")
                .is_none()
        );
        let required = spec["components"]["schemas"]["ProtectionEventSchema"]["required"]
            .as_array()
            .unwrap();
        assert!(
            !required
                .iter()
                .any(|value| value == "process" || value == "mitre_techniques")
        );
    }

    #[tokio::test]
    async fn openapi_ca_media_type_matches_public_router() {
        let response = build_public_enroll_router(AppState::default())
            .oneshot(
                Request::builder()
                    .uri("/api/v1/ca.pem")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let media_type = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        assert!(
            spec["paths"]["/api/v1/ca.pem"]["get"]["responses"]["200"]["content"]
                .get(media_type)
                .is_some()
        );
        assert!(
            spec["paths"]["/api/v1/protection/events/ocsf"]["get"]["responses"]["200"]["content"]
                .get("application/x-ndjson")
                .is_some()
        );
    }

    #[test]
    fn report_openapi_describes_formats_and_questionnaire_fields() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let export = &spec["paths"]["/api/v1/reports/compliance"]["get"];
        assert!(export["security"][0].get("admin_session").is_some());
        let content = &export["responses"]["200"]["content"];
        assert!(content.get("text/csv").is_some());
        assert!(content.get("application/pdf").is_some());
        let questionnaire = &spec["paths"]["/api/v1/reports/questionnaire"]["get"];
        assert!(questionnaire["security"][0].get("admin_session").is_some());
        let schema = &spec["components"]["schemas"]["InsuranceQuestionResultSchema"];
        let sample = zorva_core::evaluate_insurance_questionnaire(&[]);
        let sample = serde_json::to_value(&sample[0]).unwrap();
        let properties = schema["properties"].as_object().unwrap();
        let fields = sample.as_object().unwrap();
        assert_eq!(
            properties.keys().collect::<Vec<_>>(),
            fields.keys().collect::<Vec<_>>()
        );
        assert_eq!(
            spec["components"]["schemas"]["InsuranceAnswerSchema"]["enum"],
            serde_json::json!(["yes", "partly", "no", "unknown"])
        );
    }

    #[test]
    fn exception_openapi_matches_wire_types_and_authentication() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let request = serde_json::json!({"check_id":"boot.secure_boot", "scope_kind":"device", "scope_target_id":"device-id", "reason":"maintenance", "expires_at":"2027-01-01T00:00:00Z"});
        let request = serde_json::to_value(
            serde_json::from_value::<zorva_core::CreateExceptionRequest>(request).unwrap(),
        )
        .unwrap();
        let response = serde_json::json!({"exception_id":"id", "check_id":"boot.secure_boot", "scope_kind":"device", "scope_target_id":"device-id", "reason":"maintenance", "created_by":"admin", "created_at":"2026-12-01T00:00:00Z", "expires_at":"2027-01-01T00:00:00Z"});
        let response = serde_json::to_value(
            serde_json::from_value::<zorva_core::CheckException>(response).unwrap(),
        )
        .unwrap();
        for (name, wire) in [
            ("CreateExceptionSchema", request),
            ("CheckExceptionSchema", response),
        ] {
            let properties = spec["components"]["schemas"][name]["properties"]
                .as_object()
                .unwrap();
            assert_eq!(
                properties.keys().collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        assert_eq!(
            spec["components"]["schemas"]["ExceptionScopeSchema"]["enum"],
            serde_json::json!(["fleet", "device", "group"])
        );
        for (path, method) in [
            ("/api/v1/exceptions", "get"),
            ("/api/v1/exceptions", "post"),
            ("/api/v1/exceptions/expiring", "get"),
            ("/api/v1/exceptions/{exception_id}", "delete"),
        ] {
            let operation = &spec["paths"][path][method];
            assert!(operation["security"][0].get("admin_session").is_some());
            if method != "get" {
                assert!(
                    operation["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|p| p["name"] == "x-csrf-token" && p["required"] == true)
                );
            }
        }
    }

    #[test]
    fn pack_openapi_matches_wire_fields_and_authentication() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let wire = serde_json::json!({"id":"custom", "name":"Custom", "description":"Example", "version":"1", "entries":[{"check_id":"boot.secure_boot", "mode":"report", "params":{"flag":true,"count":2,"text":"a","list":["a"]}}], "copy_from":"recommended"});
        let request: zorva_core::UpsertCheckPackRequest = serde_json::from_value(wire).unwrap();
        let request = serde_json::to_value(request).unwrap();
        let pack = serde_json::to_value(zorva_core::builtin_check_packs().remove(0)).unwrap();
        for (name, value) in [
            ("UpsertCheckPackSchema", &request),
            ("StoredCheckPackSchema", &pack),
            ("PackEntrySchema", &request["entries"][0]),
        ] {
            let fields = spec["components"]["schemas"][name]["properties"]
                .as_object()
                .unwrap();
            assert_eq!(
                fields.keys().collect::<Vec<_>>(),
                value.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        assert_eq!(
            spec["components"]["schemas"]["CheckModeSchema"]["enum"],
            serde_json::json!(["off", "report", "enforce"])
        );
        let required = spec["components"]["schemas"]["UpsertCheckPackSchema"]["required"]
            .as_array()
            .unwrap();
        assert!(
            !required
                .iter()
                .any(|field| field == "id" || field == "entries" || field == "copy_from")
        );
        for (path, method) in [
            ("/api/v1/packs", "get"),
            ("/api/v1/packs", "post"),
            ("/api/v1/packs/{id}", "get"),
            ("/api/v1/packs/{id}", "put"),
            ("/api/v1/packs/{id}", "delete"),
        ] {
            let operation = &spec["paths"][path][method];
            assert!(operation["security"][0].get("admin_session").is_some());
            if method != "get" {
                assert!(
                    operation["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|p| p["name"] == "x-csrf-token" && p["required"] == true)
                );
            }
        }
    }

    #[test]
    fn assignment_openapi_matches_wire_fields_and_nullable_read() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let override_wire = serde_json::json!({"check_id":"boot.secure_boot", "mode":"report", "severity":"high", "params":{"flag":true}});
        let resolved = serde_json::json!({"check_id":"boot.secure_boot", "mode":"report", "params":{}, "auto_confirm":false, "confirmed":false, "opt_in_fix":false, "settings_key":"pack:1", "excepted_until":"2027-01-01T00:00:00Z"});
        let request = serde_json::json!({"pack_id":"recommended", "overrides":[override_wire.clone()], "maintenance_window_utc":"02:00-04:00"});
        let response = serde_json::json!({"device_id":"00000000-0000-0000-0000-000000000001", "pack_id":"recommended", "pack_version":"1", "overrides":[override_wire.clone()], "maintenance_window_utc":"02:00-04:00", "resolved_checks":[resolved.clone()], "excluded_checks":[{"check_id":"windows.firewall.enabled", "reason":"unqualified_edition"}], "updated_at":"2026-12-01T00:00:00Z"});
        let request = serde_json::to_value(
            serde_json::from_value::<zorva_core::DeviceAssignmentRequest>(request).unwrap(),
        )
        .unwrap();
        let response = serde_json::to_value(
            serde_json::from_value::<zorva_core::DeviceAssignment>(response).unwrap(),
        )
        .unwrap();
        for (name, wire) in [
            ("DeviceAssignmentRequestSchema", &request),
            ("DeviceAssignmentSchema", &response),
            ("CheckOverrideSchema", &response["overrides"][0]),
            ("ResolvedCheckSchema", &response["resolved_checks"][0]),
            ("ExclusionSchema", &response["excluded_checks"][0]),
        ] {
            let properties = spec["components"]["schemas"][name]["properties"]
                .as_object()
                .unwrap();
            assert_eq!(
                properties.keys().collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        let path = &spec["paths"]["/api/v1/devices/{id}/assignment"];
        for method in ["get", "put"] {
            assert!(path[method]["security"][0].get("admin_session").is_some());
        }
        assert!(
            path["put"]["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "x-csrf-token" && p["required"] == true)
        );
        assert!(
            path["get"]["responses"]["200"]["content"]["application/json"]["schema"]["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["type"] == "null")
        );
    }

    #[test]
    fn alert_channel_openapi_matches_wire_fields_and_authentication() {
        use zorva_core::AlertEventKind;
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let request: zorva_core::CreateAlertChannelRequest =
            serde_json::from_value(serde_json::json!({
                "name":"Alerts", "kind":"webhook", "target":"https://example.test", "secret":"key"
            }))
            .unwrap();
        let view: zorva_core::AlertChannelView = serde_json::from_value(serde_json::json!({
            "channel_id":"id", "name":"Alerts", "kind":"webhook", "target":"https://example.test",
            "recipient":null, "has_secret":true, "event_filters":[], "daily_digest":false,
            "quiet_start_hour":null, "quiet_end_hour":null, "dedup_window_secs":3600,
            "enabled":true, "created_at":"2026-12-01T00:00:00Z"
        }))
        .unwrap();
        for (name, wire) in [
            (
                "CreateAlertChannelSchema",
                serde_json::to_value(request).unwrap(),
            ),
            ("AlertChannelSchema", serde_json::to_value(view).unwrap()),
        ] {
            assert_eq!(
                spec["components"]["schemas"][name]["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>()
            );
        }
        let required = spec["components"]["schemas"]["CreateAlertChannelSchema"]["required"]
            .as_array()
            .unwrap();
        for optional in [
            "recipient",
            "secret",
            "event_filters",
            "daily_digest",
            "quiet_start_hour",
            "quiet_end_hour",
            "dedup_window_secs",
        ] {
            assert!(
                !required.iter().any(|field| field == optional),
                "{optional} is optional on the wire"
            );
        }
        for (path, method) in [
            ("/api/v1/alerts/channels", "get"),
            ("/api/v1/alerts/channels", "post"),
            ("/api/v1/alerts/channels/{channel_id}", "delete"),
            ("/api/v1/alerts/channels/{channel_id}/test", "post"),
        ] {
            let operation = &spec["paths"][path][method];
            assert!(operation["security"][0].get("admin_session").is_some());
            if method != "get" {
                assert!(
                    operation["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|p| p["name"] == "x-csrf-token" && p["required"] == true)
                );
            }
        }
        let variants = [
            AlertEventKind::CriticalHighCheckFailed,
            AlertEventKind::DeviceNonCompliantOrStale,
            AlertEventKind::TamperEvent,
            AlertEventKind::EnforcementCircuitBreakerTripped,
            AlertEventKind::ExceptionExpiringSoon,
            AlertEventKind::CertOrTokenExpiring,
            AlertEventKind::TestAlert,
        ];
        assert_eq!(
            spec["components"]["schemas"]["AlertEventKindSchema"]["enum"],
            serde_json::to_value(variants).unwrap()
        );
        assert_eq!(
            spec["components"]["schemas"]["AlertChannelKindSchema"]["enum"],
            serde_json::to_value([
                zorva_core::AlertChannelKind::Smtp,
                zorva_core::AlertChannelKind::Ntfy,
                zorva_core::AlertChannelKind::Webhook
            ])
            .unwrap()
        );
        assert!(
            spec["components"]["schemas"]["AlertChannelSchema"]["properties"]
                .get("secret")
                .is_none()
        );
    }

    #[test]
    fn check_and_fleet_openapi_matches_wire_data() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let definition: zorva_core::CheckDefinition = serde_json::from_value(serde_json::json!({
            "id":"disk.test", "title":"Test", "description":"Check", "area":"disk", "severity":"high",
            "default_mode":"report", "remediation_kind":"manual", "remediation_hint":"Fix",
            "requires_confirmation":false, "reboot_required":false, "params":[], "references":[]
        })).unwrap();
        let result: zorva_core::CheckResult = serde_json::from_value(serde_json::json!({
            "check_id":"disk.test", "status":"fail", "mode":"report", "enforcement":{"previewed":{"changes":["change"]}},
            "summary":"Failed", "details":"detail", "remediation_hint":"fix", "evaluated_at":"2026-12-01T00:00:00Z", "duration_ms":1
        })).unwrap();
        let history: zorva_core::CheckHistoryEntry = serde_json::from_value(serde_json::json!({
            "check_id":"disk.test", "previous_status":"pass", "new_status":"fail", "summary":"Failed", "changed_at":"2026-12-01T00:00:00Z"
        })).unwrap();
        let checks: zorva_core::DeviceChecksResponse = serde_json::from_value(serde_json::json!({
            "device_id":"00000000-0000-0000-0000-000000000001", "state":"non_compliant", "score":0,
            "results":[serde_json::to_value(&result).unwrap()], "excepted_checks":[]
        }))
        .unwrap();
        let fleet: zorva_core::FleetComplianceReport = serde_json::from_value(serde_json::json!({
            "fleet_score":0, "total_devices":1, "counts_by_state":{"compliant":0,"at_risk":0,"non_compliant":1,"stale":0},
            "top_failing_checks":[{"check_id":"disk.test","title":"Test","severity":"high","failing_devices":1}]
        })).unwrap();
        let fleet = serde_json::to_value(fleet).unwrap();
        for (name, wire) in [
            (
                "CheckDefinitionSchema",
                serde_json::to_value(definition).unwrap(),
            ),
            ("CheckResultSchema", serde_json::to_value(result).unwrap()),
            ("CheckHistorySchema", serde_json::to_value(history).unwrap()),
            ("DeviceChecksSchema", serde_json::to_value(checks).unwrap()),
            ("FleetComplianceSchema", fleet.clone()),
            ("FleetStateCountsSchema", fleet["counts_by_state"].clone()),
            ("FailingCheckSchema", fleet["top_failing_checks"][0].clone()),
        ] {
            assert_eq!(
                spec["components"]["schemas"][name]["properties"]
                    .as_object()
                    .unwrap()
                    .keys()
                    .collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>(),
                "{name}"
            );
        }
        let schema = &spec["components"]["schemas"]["EnforcementOutcomeSchema"];
        assert!(schema.to_string().contains("previewed"));
        for path in [
            "/api/v1/checks",
            "/api/v1/devices/{id}/checks",
            "/api/v1/devices/{id}/checks/{check}/history",
            "/api/v1/fleet/compliance",
        ] {
            assert!(
                spec["paths"][path]["get"]["security"][0]
                    .get("admin_session")
                    .is_some()
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "checks synchronization fields and wire enum values together"
    )]
    fn sync_openapi_matches_wire_fields_and_device_authentication() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let operation = &spec["paths"]["/api/v1/sync"]["post"];
        assert!(operation["security"][0].get("device_certificate").is_some());
        let request: SyncRequest = serde_json::from_value(serde_json::json!({
            "device_id":"00000000-0000-0000-0000-000000000001", "hostname":"host", "platform":"fedora", "form_factor":"desktop",
            "status":{"os_version":"45", "compliant":true, "last_seen":"2026-01-01T00:00:00Z"}
        })).unwrap();
        let response: SyncResponse = serde_json::from_value(serde_json::json!({
            "enrollment":"enrolled", "spec":{}, "synced_at":"2026-01-01T00:00:00Z"
        }))
        .unwrap();
        let status = serde_json::to_value(&request.status).unwrap();
        let policy = serde_json::to_value(&response.spec).unwrap();
        let package_summary = status["package_summary"].clone();
        for (name, wire) in [
            ("SyncDeviceStatusSchema", status),
            ("SyncDeviceSpecSchema", policy),
            ("SyncPackageSummarySchema", package_summary),
            ("SyncRequestSchema", serde_json::to_value(request).unwrap()),
            (
                "SyncResponseSchema",
                serde_json::to_value(response).unwrap(),
            ),
        ] {
            let properties = spec["components"]["schemas"][name]["properties"]
                .as_object()
                .unwrap();
            for key in wire.as_object().unwrap().keys() {
                assert!(properties.contains_key(key), "{name} missing {key}");
            }
        }
        let required = spec["components"]["schemas"]["SyncRequestSchema"]["required"]
            .as_array()
            .unwrap();
        for key in ["device_id", "hostname", "platform", "form_factor", "status"] {
            assert!(required.contains(&serde_json::json!(key)));
        }
        assert!(!required.contains(&serde_json::json!("check_catalog")));
        for (name, absent) in [
            (
                "SyncDeviceStatusSchema",
                ["protection_state", "protection_summary", "mesh_state"].as_slice(),
            ),
            (
                "SyncDeviceSpecSchema",
                ["protection", "host_isolation"].as_slice(),
            ),
        ] {
            let schema = &spec["components"]["schemas"][name];
            for field in absent {
                assert!(
                    schema["properties"].get(field).is_some(),
                    "{name} missing {field}"
                );
            }
        }
        for (name, values) in [
            (
                "SyncPackageDataStatusSchema",
                serde_json::to_value([
                    zorva_core::PackageDataStatus::Available,
                    zorva_core::PackageDataStatus::Unavailable,
                    zorva_core::PackageDataStatus::Unknown,
                ])
                .unwrap(),
            ),
            (
                "SyncAdvisorySeveritySchema",
                serde_json::to_value([
                    zorva_core::AdvisorySeverity::Unknown,
                    zorva_core::AdvisorySeverity::Low,
                    zorva_core::AdvisorySeverity::Moderate,
                    zorva_core::AdvisorySeverity::Important,
                    zorva_core::AdvisorySeverity::Critical,
                ])
                .unwrap(),
            ),
            (
                "SyncProtectionStatusSchema",
                serde_json::to_value([
                    zorva_core::protection::ProtectionStatus::Protected,
                    zorva_core::protection::ProtectionStatus::Degraded,
                    zorva_core::protection::ProtectionStatus::Isolated,
                ])
                .unwrap(),
            ),
            (
                "SyncMeshStateSchema",
                serde_json::to_value([
                    zorva_core::MeshConfigurationState::Disabled,
                    zorva_core::MeshConfigurationState::Pending,
                    zorva_core::MeshConfigurationState::Configured,
                    zorva_core::MeshConfigurationState::Error,
                ])
                .unwrap(),
            ),
        ] {
            assert_eq!(
                spec["components"]["schemas"][name]["enum"], values,
                "{name}"
            );
        }

        for (name, values) in [
            (
                "SyncPlatformSchema",
                serde_json::to_value([
                    Platform::Hatos,
                    Platform::Fedora,
                    Platform::Windows,
                    Platform::MacOs,
                    Platform::Ios,
                    Platform::Android,
                ])
                .unwrap(),
            ),
            (
                "SyncFormFactorSchema",
                serde_json::to_value([
                    FormFactor::Mobile,
                    FormFactor::Iot,
                    FormFactor::Desktop,
                    FormFactor::Server,
                ])
                .unwrap(),
            ),
            (
                "SyncEnrollmentSchema",
                serde_json::to_value([
                    EnrollmentState::Standalone,
                    EnrollmentState::Pending,
                    EnrollmentState::Enrolled,
                    EnrollmentState::Revoked,
                ])
                .unwrap(),
            ),
        ] {
            assert_eq!(
                spec["components"]["schemas"][name]["enum"], values,
                "{name}"
            );
        }

        assert_eq!(
            spec["components"]["schemas"]["SyncProtectionEventPageSchema"]["properties"]["events"]
                ["type"],
            "array"
        );
    }

    #[test]
    fn telemetry_openapi_matches_wire_fields() {
        let api = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let policy = zorva_core::TelemetryPolicy {
            metrics: Some(zorva_core::MetricsPolicy::default()),
            logs: Some(zorva_core::LogsPolicy::default()),
        };
        let status = zorva_core::TelemetryStatus {
            metrics_on: false,
            logs_on: false,
            last_upload_at: None,
            spool_bytes: 0,
            dropped_records: 0,
            last_error: None,
        };
        let wire = serde_json::to_value(policy).unwrap();
        for (name, value) in [
            ("SyncTelemetryPolicySchema", wire.clone()),
            ("SyncMetricsPolicySchema", wire["metrics"].clone()),
            ("SyncLogsPolicySchema", wire["logs"].clone()),
            (
                "SyncTelemetryStatusSchema",
                serde_json::to_value(status).unwrap(),
            ),
        ] {
            let properties = api["components"]["schemas"][name]["properties"]
                .as_object()
                .unwrap();
            for key in value.as_object().unwrap().keys() {
                assert!(properties.contains_key(key), "{name} missing {key}");
            }
        }
        for name in ["SyncDeviceSpecSchema", "SyncDeviceStatusSchema"] {
            assert!(
                api["components"]["schemas"][name]["properties"]
                    .get("telemetry")
                    .is_some()
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "compares each sync inventory schema with shared wire types"
    )]
    fn sync_inventory_schemas_match_shared_wire_types() {
        fn wire<T: serde::de::DeserializeOwned + serde::Serialize>(
            value: serde_json::Value,
        ) -> serde_json::Value {
            serde_json::to_value(serde_json::from_value::<T>(value).unwrap()).unwrap()
        }
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let summary = serde_json::json!({"installed_count":1,"updates_available_count":1,"security_updates_count":1,"highest_severity":"critical","updates_status":"available","security_advisories_status":"unknown"});
        let flatpak_summary =
            serde_json::json!({"installed_count":1,"remotes_count":1,"updates_available_count":1});
        let firmware_summary = serde_json::json!({"hsi_level":"HSI:2","device_count":1,"pending_updates":1,"pending_security_updates":1});
        let cases = [
            (
                "SyncInstalledPackageSchema",
                wire::<zorva_core::InstalledPackage>(
                    serde_json::json!({"name":"n","epoch":0,"version":"1","release":"2","arch":"x86_64"}),
                ),
            ),
            (
                "SyncAvailableUpdateSchema",
                wire::<zorva_core::AvailableUpdate>(
                    serde_json::json!({"name":"n","current_version":"1","available_version":"2","arch":"x86_64","repository":"repo","advisory_id":"id","severity":"critical"}),
                ),
            ),
            (
                "SyncSecurityAdvisorySchema",
                wire::<zorva_core::SecurityAdvisory>(
                    serde_json::json!({"id":"id","title":"title","severity":"critical","cves":["CVE-1"],"packages":["n"],"issued_at":"2026-01-01T00:00:00Z"}),
                ),
            ),
            (
                "SyncPackageInventorySchema",
                wire::<zorva_core::PackageInventory>(
                    serde_json::json!({"collected_at":"2026-01-01T00:00:00Z","summary":summary,"installed":[],"updates":[],"security_advisories":[]}),
                ),
            ),
            (
                "SyncFlatpakAppSchema",
                wire::<zorva_core::FlatpakApp>(
                    serde_json::json!({"app_id":"app","name":"n","version":"1","branch":"stable","origin":"repo","installation":"system","runtime":"runtime"}),
                ),
            ),
            (
                "SyncFlatpakRuntimeSchema",
                wire::<zorva_core::FlatpakRuntime>(
                    serde_json::json!({"runtime_id":"runtime","name":"n","version":"1","branch":"stable","origin":"repo","installation":"user"}),
                ),
            ),
            (
                "SyncFlatpakRemoteSchema",
                wire::<zorva_core::FlatpakRemote>(
                    serde_json::json!({"name":"n","url":"https://example.test","installation":"system","filtered":true,"disabled":false}),
                ),
            ),
            (
                "SyncFlatpakUpdateSchema",
                wire::<zorva_core::FlatpakUpdate>(
                    serde_json::json!({"app_id":"app","branch":"stable","origin":"repo","version":"1"}),
                ),
            ),
            (
                "SyncFlatpakSummarySchema",
                wire::<zorva_core::FlatpakSummary>(flatpak_summary.clone()),
            ),
            (
                "SyncUserFlatpakInventorySchema",
                wire::<zorva_core::UserFlatpakInventory>(
                    serde_json::json!({"uid":1000,"received_at":"2026-01-01T00:00:00Z","apps_collected":true,"apps":[],"runtimes_collected":false,"runtimes":[]}),
                ),
            ),
            (
                "SyncFlatpakInventorySchema",
                wire::<zorva_core::FlatpakInventory>(
                    serde_json::json!({"collected_at":"2026-01-01T00:00:00Z","summary":flatpak_summary,"apps":[],"apps_collected":true,"runtimes":[],"runtimes_collected":false,"remotes":[],"updates":[]}),
                ),
            ),
            (
                "SyncFirmwareDeviceSchema",
                wire::<zorva_core::FirmwareDevice>(
                    serde_json::json!({"device_id":"id","name":"n","vendor":"vendor","current_version":"1","available_version":"2","security_update":true,"embargoed":false}),
                ),
            ),
            (
                "SyncFirmwareSummarySchema",
                wire::<zorva_core::FirmwareSummary>(firmware_summary.clone()),
            ),
            (
                "SyncFirmwareInventorySchema",
                wire::<zorva_core::FirmwareInventory>(
                    serde_json::json!({"collected_at":"2026-01-01T00:00:00Z","summary":firmware_summary,"devices":[]}),
                ),
            ),
        ];
        for (name, wire) in cases {
            let properties = spec["components"]["schemas"][name]["properties"]
                .as_object()
                .unwrap();
            assert_eq!(
                properties.keys().collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>(),
                "{name}"
            );
        }
        assert_eq!(
            spec["components"]["schemas"]["SyncFlatpakInstallationSchema"]["enum"],
            serde_json::to_value([
                zorva_core::FlatpakInstallation::System,
                zorva_core::FlatpakInstallation::User
            ])
            .unwrap()
        );
        for key in ["apps_collected", "runtimes_collected", "user_inventories"] {
            assert!(
                !spec["components"]["schemas"]["SyncFlatpakInventorySchema"]["required"]
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!(key))
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "compares sync command and audit schemas with shared wire types"
    )]
    fn sync_command_and_audit_schemas_match_wire_types() {
        fn wire<T: serde::de::DeserializeOwned + serde::Serialize>(
            value: serde_json::Value,
        ) -> serde_json::Value {
            serde_json::to_value(serde_json::from_value::<T>(value).unwrap()).unwrap()
        }
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let payload = serde_json::json!({"command_id":"cmd","device_id":"00000000-0000-0000-0000-000000000001","kind":"lock","sequence":1,"issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-02T00:00:00Z","sample_sha256": "a".repeat(64), "wipe_target_device":null,"issued_by_admin_id":null});
        let cases = [
            (
                "SyncCommandPayloadSchema",
                wire::<zorva_core::RemoteCommandPayload>(payload.clone()),
            ),
            (
                "SyncSignedCommandSchema",
                wire::<zorva_core::SignedRemoteCommand>(
                    serde_json::json!({"payload":payload,"key_id":"key","signature_b64":"sig","lifecycle":"queued","result_message":null,"updated_at":"2026-01-01T00:00:00Z"}),
                ),
            ),
            (
                "SyncRepoDefinitionSchema",
                wire::<zorva_core::RepoDefinition>(
                    serde_json::json!({"id":"id","name":"name","baseurl":"https://example.test","metalink":null,"enabled":true,"gpgcheck":true,"repo_gpgcheck":false,"gpgkey":null,"source":"usr","file_path":"/usr/repo"}),
                ),
            ),
            (
                "SyncTrustedPgpKeySchema",
                wire::<zorva_core::TrustedOpenPgpKey>(
                    serde_json::json!({"rpm_name":"pkg","key_id":"id","summary":"summary"}),
                ),
            ),
            (
                "SyncRepoAuditSchema",
                wire::<zorva_core::RepoAuditReport>(
                    serde_json::json!({"repos":[],"trusted_keys":[],"unsigned_packages":[],"violations":[],"compliant":true}),
                ),
            ),
            (
                "SyncVolumeEncryptionSchema",
                wire::<zorva_core::VolumeEncryptionStatus>(
                    serde_json::json!({"mount_point":"/","device_path":"/dev/test","backend":"luks2","encrypted":true,"cipher":null,"keyslot_count":null,"tpm2_bound":false,"clevis_bound":false,"stratis_pool":null}),
                ),
            ),
            (
                "SyncDiskEncryptionSchema",
                wire::<zorva_core::DiskEncryptionPosture>(
                    serde_json::json!({"root_encrypted":true,"home_encrypted":true,"tpm2_auto_unlock":true,"compliant":true,"volumes":[],"notes":[]}),
                ),
            ),
        ];
        for (name, wire) in cases {
            let properties = spec["components"]["schemas"][name]["properties"]
                .as_object()
                .unwrap();
            assert_eq!(
                properties.keys().collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>(),
                "{name}"
            );
        }
        for (name, values) in [
            (
                "SyncCommandKindSchema",
                serde_json::to_value([
                    zorva_core::RemoteCommandKind::Lock,
                    zorva_core::RemoteCommandKind::Reboot,
                    zorva_core::RemoteCommandKind::VtLockdown,
                    zorva_core::RemoteCommandKind::CryptographicWipe,
                    zorva_core::RemoteCommandKind::IsolateHost,
                    zorva_core::RemoteCommandKind::ReleaseIsolation,
                    zorva_core::RemoteCommandKind::RerunChecks,
                    zorva_core::RemoteCommandKind::RequestSample,
                ])
                .unwrap(),
            ),
            (
                "SyncCommandLifecycleSchema",
                serde_json::to_value([
                    zorva_core::CommandLifecycle::Queued,
                    zorva_core::CommandLifecycle::Delivered,
                    zorva_core::CommandLifecycle::Running,
                    zorva_core::CommandLifecycle::Succeeded,
                    zorva_core::CommandLifecycle::Failed,
                    zorva_core::CommandLifecycle::Expired,
                ])
                .unwrap(),
            ),
            (
                "SyncRepoSourceSchema",
                serde_json::to_value([zorva_core::RepoSource::Usr, zorva_core::RepoSource::Etc])
                    .unwrap(),
            ),
            (
                "SyncEncryptionBackendSchema",
                serde_json::to_value([
                    zorva_core::EncryptionBackend::Luks2,
                    zorva_core::EncryptionBackend::Stratis,
                    zorva_core::EncryptionBackend::Unencrypted,
                    zorva_core::EncryptionBackend::Unknown,
                ])
                .unwrap(),
            ),
        ] {
            assert_eq!(
                spec["components"]["schemas"][name]["enum"], values,
                "{name}"
            );
        }
    }

    #[test]
    fn device_inventory_openapi_describes_wire_fields_and_admin_access() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let record: DeviceRecord = serde_json::from_value(serde_json::json!({
            "id":"00000000-0000-0000-0000-000000000001", "hostname":"host", "platform":"fedora", "form_factor":"desktop", "enrollment":"enrolled",
            "spec":{}, "status":{"os_version":"45", "compliant":true, "last_seen":"2026-01-01T00:00:00Z"}
        })).unwrap();
        let wire = serde_json::to_value(&record).unwrap();
        let properties = spec["components"]["schemas"]["DeviceRecordSchema"]["properties"]
            .as_object()
            .unwrap();
        assert_eq!(
            properties.keys().collect::<Vec<_>>(),
            wire.as_object().unwrap().keys().collect::<Vec<_>>()
        );
        let listing = serde_json::to_value(DeviceListResponse {
            devices: vec![record],
        })
        .unwrap();
        assert_eq!(
            spec["components"]["schemas"]["DeviceListResponseSchema"]["properties"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            listing.as_object().unwrap().keys().collect::<Vec<_>>()
        );
        for (path, response) in [
            ("/api/v1/devices", "DeviceListResponseSchema"),
            ("/api/v1/devices/{id}", "DeviceRecordSchema"),
            (
                "/api/v1/devices/{id}/packages",
                "ReportedPackageInventorySchema",
            ),
            (
                "/api/v1/devices/{id}/flatpaks",
                "ReportedFlatpakInventorySchema",
            ),
            (
                "/api/v1/devices/{id}/firmware",
                "ReportedFirmwareInventorySchema",
            ),
        ] {
            let operation = &spec["paths"][path]["get"];
            assert!(
                operation["security"][0].get("admin_session").is_some(),
                "{path}"
            );
            assert_eq!(
                operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
                format!("#/components/schemas/{response}")
            );
        }
        for name in [
            "ReportedPackageInventorySchema",
            "ReportedFlatpakInventorySchema",
            "ReportedFirmwareInventorySchema",
        ] {
            let parts = spec["components"]["schemas"][name]["allOf"]
                .as_array()
                .unwrap();
            assert!(
                parts
                    .iter()
                    .any(|part| part["required"].as_array().is_some_and(
                        |values| values.contains(&serde_json::json!("inventory_reported"))
                    ) && part["properties"]["inventory_reported"]["type"] == "boolean"),
                "{name}"
            );
        }
        let params = spec["paths"]["/api/v1/devices/{id}/packages"]["get"]["parameters"]
            .as_array()
            .unwrap();
        for name in ["id", "security_only", "search"] {
            assert!(params.iter().any(|p| p["name"] == name), "{name}");
        }
        assert!(spec["paths"]["/api/v1/devices/{id}/firmware"]["get"]["responses"]["200"]["description"].as_str().unwrap().contains("does not establish"));
    }

    #[test]
    fn group_and_rollout_openapi_matches_wire_data_and_access() {
        fn wire<T: serde::de::DeserializeOwned + serde::Serialize>(
            value: serde_json::Value,
        ) -> serde_json::Value {
            serde_json::to_value(serde_json::from_value::<T>(value).unwrap()).unwrap()
        }
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for (name, wire) in [
            (
                "GroupCreateSchema",
                wire::<zorva_core::UpsertGroupRequest>(
                    serde_json::json!({"name":"group","priority":100,"tags":[],"spec":{},"pack_id":null,"pack_version":null,"check_overrides":[],"device_ids":[]}),
                ),
            ),
            (
                "DeviceGroupSchema",
                wire::<zorva_core::DeviceGroup>(
                    serde_json::json!({"group_id":"group","name":"group","priority":100,"tags":[],"spec":{},"pack_id":null,"pack_version":null,"check_overrides":[],"device_ids":[],"created_at":"2026-01-01T00:00:00Z"}),
                ),
            ),
            (
                "RolloutCreateSchema",
                wire::<zorva_core::CreateRolloutRequest>(
                    serde_json::json!({"name":"rollout","group_id":"group","pack_id":null,"from_pack_version":null,"to_pack_version":null,"failure_threshold_percent":5}),
                ),
            ),
            (
                "RolloutRingSchema",
                wire::<zorva_core::RolloutRing>(
                    serde_json::json!({"rollout_id":"id","name":"rollout","group_id":"group","pack_id":null,"from_pack_version":null,"to_pack_version":null,"stage":"canary","failure_threshold_percent":5,"evaluated_count":0,"failed_count":0,"updated_at":"2026-01-01T00:00:00Z"}),
                ),
            ),
        ] {
            let properties = spec["components"]["schemas"][name]["properties"]
                .as_object()
                .unwrap();
            assert_eq!(
                properties.keys().collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>(),
                "{name}"
            );
        }
        assert_eq!(
            spec["components"]["schemas"]["RolloutStageSchema"]["enum"],
            serde_json::to_value([
                zorva_core::RolloutStage::Canary,
                zorva_core::RolloutStage::Pilot,
                zorva_core::RolloutStage::Broad,
                zorva_core::RolloutStage::Halted,
                zorva_core::RolloutStage::Completed
            ])
            .unwrap()
        );
        for (path, method, mutation) in [
            ("/api/v1/groups", "get", false),
            ("/api/v1/groups", "post", true),
            ("/api/v1/groups/{group_id}", "delete", true),
            ("/api/v1/rollouts", "get", false),
            ("/api/v1/rollouts", "post", true),
            ("/api/v1/rollouts/{rollout_id}/advance", "post", true),
        ] {
            let operation = &spec["paths"][path][method];
            assert!(
                operation["security"][0].get("admin_session").is_some(),
                "{path} {method}"
            );
            if mutation {
                assert!(
                    operation["parameters"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|p| p["name"] == "x-csrf-token" && p["required"] == true),
                    "{path} {method}"
                );
            }
        }
        assert!(
            spec["paths"]["/api/v1/rollouts/{rollout_id}/advance"]["post"]["responses"]
                .get("422")
                .is_some()
        );
    }

    #[test]
    fn fleet_audit_openapi_matches_wire_types_and_access() {
        fn wire<T: serde::de::DeserializeOwned + serde::Serialize>(
            value: serde_json::Value,
        ) -> serde_json::Value {
            serde_json::to_value(serde_json::from_value::<T>(value).unwrap()).unwrap()
        }
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for (name, wire) in [
            (
                "FleetAuditEventSchema",
                wire::<zorva_core::FleetAuditEvent>(
                    serde_json::json!({"event_id":"id","device_id":null,"category":"group_update","actor":"admin","summary":"summary","occurred_at":"2026-01-01T00:00:00Z"}),
                ),
            ),
            (
                "FleetAuditSinkCreateSchema",
                wire::<zorva_core::CreateAuditSinkRequest>(
                    serde_json::json!({"kind":"webhook","target_url":"https://example.test"}),
                ),
            ),
            (
                "FleetAuditSinkSchema",
                wire::<zorva_core::AuditSinkConfig>(
                    serde_json::json!({"sink_id":"id","kind":"webhook","target_url":"https://example.test","enabled":true,"created_at":"2026-01-01T00:00:00Z"}),
                ),
            ),
        ] {
            let properties = spec["components"]["schemas"][name]["properties"]
                .as_object()
                .unwrap();
            assert_eq!(
                properties.keys().collect::<Vec<_>>(),
                wire.as_object().unwrap().keys().collect::<Vec<_>>(),
                "{name}"
            );
        }
        assert_eq!(
            spec["components"]["schemas"]["FleetAuditSinkKindSchema"]["enum"],
            serde_json::to_value([
                zorva_core::AuditSinkKind::Rfc5425Syslog,
                zorva_core::AuditSinkKind::Webhook
            ])
            .unwrap()
        );
        for (path, method) in [
            ("/api/v1/audit", "get"),
            ("/api/v1/audit/sinks", "get"),
            ("/api/v1/audit/sinks", "post"),
        ] {
            assert!(
                spec["paths"][path][method]["security"][0]
                    .get("admin_session")
                    .is_some(),
                "{path} {method}"
            );
        }
        let create = &spec["paths"]["/api/v1/audit/sinks"]["post"];
        assert!(
            create["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "x-csrf-token" && p["required"] == true)
        );
        assert!(
            create["responses"]["201"]["description"]
                .as_str()
                .unwrap()
                .contains("best-effort")
        );
    }

    #[test]
    fn device_policy_openapi_requires_session_and_csrf() {
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        for (path, method) in [
            ("/api/v1/devices/{id}/spec", "put"),
            (
                "/api/v1/devices/{id}/checks/{check}/confirm-enforcement",
                "post",
            ),
        ] {
            let op = &spec["paths"][path][method];
            assert!(op["security"][0].get("admin_session").is_some());
            assert!(
                op["parameters"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|p| p["name"] == "x-csrf-token" && p["required"] == true)
            );
            assert!(op["requestBody"]["content"]["application/json"]["schema"].is_object());
            assert!(op["responses"]["200"]["content"]["application/json"]["schema"].is_object());
        }
        let request = &spec["components"]["schemas"]["ConfirmEnforcementRequestSchema"];
        assert!(request["properties"]["opt_in_fix"].is_object());
        assert!(
            !request["required"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item == "opt_in_fix"))
        );
        let response = &spec["components"]["schemas"]["ConfirmEnforcementResponseSchema"];
        for field in ["device_id", "check_id", "confirmed", "opt_in_fix"] {
            assert!(
                response["required"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|item| item == field)
            );
        }
    }

    #[test]
    fn openapi_references_parameters_and_operation_ids_are_consistent() {
        fn check_references(root: &serde_json::Value, value: &serde_json::Value) {
            match value {
                serde_json::Value::Object(object) => {
                    if let Some(reference) = object.get("$ref").and_then(serde_json::Value::as_str)
                        && let Some(pointer) = reference.strip_prefix('#')
                    {
                        assert!(
                            root.pointer(pointer).is_some(),
                            "unresolved OpenAPI reference {reference}"
                        );
                    }
                    for child in object.values() {
                        check_references(root, child);
                    }
                }
                serde_json::Value::Array(items) => {
                    for child in items {
                        check_references(root, child);
                    }
                }
                _ => {}
            }
        }
        let spec = serde_json::to_value(ApiDoc::openapi()).unwrap();
        check_references(&spec, &spec);
        let mut operation_ids = std::collections::BTreeSet::new();
        for (path, item) in spec["paths"].as_object().unwrap() {
            let mut expected = std::collections::BTreeSet::new();
            let mut rest = path.as_str();
            while let Some((_, suffix)) = rest.split_once('{') {
                let (parameter, remaining) =
                    suffix.split_once('}').expect("unclosed path parameter");
                assert!(!parameter.is_empty(), "empty path parameter in {path}");
                expected.insert(parameter.to_owned());
                rest = remaining;
            }
            for method in [
                "get", "post", "put", "patch", "delete", "head", "options", "trace",
            ] {
                let Some(operation) = item.get(method) else {
                    continue;
                };
                let id = operation["operationId"].as_str().expect("operation ID");
                assert!(
                    !id.is_empty() && operation_ids.insert(id.to_owned()),
                    "duplicate or empty operation ID: {id}"
                );
                let parameters = item
                    .get("parameters")
                    .and_then(serde_json::Value::as_array)
                    .into_iter()
                    .flatten()
                    .chain(
                        operation
                            .get("parameters")
                            .and_then(serde_json::Value::as_array)
                            .into_iter()
                            .flatten(),
                    );
                let actual: std::collections::BTreeSet<String> = parameters
                    .filter(|parameter| parameter["in"] == "path" && parameter["required"] == true)
                    .map(|parameter| {
                        parameter["name"]
                            .as_str()
                            .expect("path parameter name")
                            .to_owned()
                    })
                    .collect();
                assert_eq!(actual, expected, "path parameters for {method} {path}");
                assert!(
                    !operation["responses"]
                        .as_object()
                        .expect("responses")
                        .is_empty(),
                    "missing responses for {method} {path}"
                );
            }
        }
    }

    #[test]
    fn openapi_document_matches_committed_snapshot() {
        let actual = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let expected: serde_json::Value = serde_json::from_str(include_str!("../openapi.json"))
            .expect("committed OpenAPI snapshot must be valid JSON");
        assert_eq!(actual, expected, "OpenAPI snapshot is out of date");
    }

    // Run explicitly after reviewing an API change:
    // cargo test -p zorva-server --lib update_openapi_snapshot -- --ignored
    #[test]
    #[ignore = "writes the committed OpenAPI snapshot"]
    fn update_openapi_snapshot() {
        let document = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let json = serde_json::to_string_pretty(&document).unwrap() + "\n";
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json"), json).unwrap();
    }

    #[tokio::test]
    async fn health_and_ready_endpoints_return_ok() {
        let app = build_router(AppState::default(), &[]);

        for uri in ["/healthz", "/readyz"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .body(Body::empty())
                        .expect("build request"),
                )
                .await
                .expect("call router");
            assert_eq!(resp.status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn inventory_responses_distinguish_missing_and_reported_empty_data() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let id = DeviceId::new();
        register_test_device(&app, id, "inventory-state").await;
        for reported in [false, true] {
            if reported {
                let DeviceStore::Memory(mem) = &state.store else {
                    panic!("expected memory store")
                };
                let mut guard = mem.write().await;
                let device = guard.devices.get_mut(&id).unwrap();
                device.packages = Some(PackageInventory::from_parts(
                    Utc::now(),
                    vec![],
                    vec![],
                    vec![],
                ));
                device.flatpak = Some(FlatpakInventory::from_parts(
                    Utc::now(),
                    vec![],
                    vec![],
                    vec![],
                ));
                device.firmware = Some(FirmwareInventory::from_parts(Utc::now(), None, vec![]));
            }
            for path in ["packages", "flatpaks", "firmware"] {
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri(format!("/api/v1/devices/{id}/{path}"))
                            .header(header::COOKIE, &cookie)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(json["inventory_reported"], reported, "{path}");
                assert!(json["collected_at"].is_string(), "{path}");
                match path {
                    "packages" => {
                        serde_json::from_slice::<PackageInventory>(&body).unwrap();
                    }
                    "flatpaks" => {
                        serde_json::from_slice::<FlatpakInventory>(&body).unwrap();
                    }
                    "firmware" => {
                        serde_json::from_slice::<FirmwareInventory>(&body).unwrap();
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    #[tokio::test]
    async fn missing_package_inventory_is_unknown_not_successful() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let device_id = DeviceId::new();
        register_test_device(&app, device_id, "without-packages").await;
        for query in ["", "?security_only=true&search=example"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/devices/{device_id}/packages{query}"))
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            let inventory: PackageInventory = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                inventory.summary.updates_status,
                zorva_core::PackageDataStatus::Unknown
            );
            assert_eq!(
                inventory.summary.security_advisories_status,
                zorva_core::PackageDataStatus::Unknown
            );
            assert_eq!(inventory.installed, []);
            assert_eq!(inventory.updates, []);
            assert_eq!(inventory.security_advisories, []);
        }
    }

    #[tokio::test]
    async fn missing_flatpak_inventory_does_not_claim_apps_were_collected() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let device_id = DeviceId::new();
        register_test_device(&app, device_id, "without-flatpaks").await;
        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device_id}/flatpaks"))
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let inventory: FlatpakInventory = serde_json::from_slice(&body).unwrap();
        assert!(!inventory.apps_collected);
        assert!(!inventory.runtimes_collected);
    }

    #[tokio::test]
    async fn user_flatpak_inventory_round_trips_through_sync_for_administrators() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let device_id = DeviceId::new();
        let peer = enroll_test_peer(&app, device_id, "flatpak-user-fixture").await;
        let mut request = build_test_sync_req(device_id, "flatpak-user-fixture");
        let mut inventory = FlatpakInventory::from_parts(Utc::now(), vec![], vec![], vec![]);
        inventory
            .user_inventories
            .push(zorva_core::UserFlatpakInventory {
                uid: 1000,
                received_at: Utc::now(),
                apps_collected: true,
                apps: vec![zorva_core::FlatpakApp {
                    app_id: "org.example.User".into(),
                    name: "App".into(),
                    version: "1".into(),
                    branch: "stable".into(),
                    origin: "remote".into(),
                    installation: zorva_core::FlatpakInstallation::User,
                    runtime: None,
                }],
                runtimes_collected: true,
                runtimes: vec![],
            });
        request.flatpak = Some(inventory);
        assert_eq!(
            test_sync(&app, peer, &request).await.status(),
            StatusCode::OK
        );
        let path = format!("/api/v1/devices/{device_id}/flatpaks");
        let anonymous = app
            .clone()
            .oneshot(Request::get(&path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        let response = app
            .oneshot(
                Request::get(&path)
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let inventory: FlatpakInventory = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(inventory.user_inventories[0].uid, 1000);
        assert_eq!(
            inventory.user_inventories[0].apps[0].app_id,
            "org.example.User"
        );
    }

    #[tokio::test]
    async fn sync_stores_packages_and_highlights_security_patches() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let device_id = DeviceId::new();

        let inv = PackageInventory::from_parts(
            Utc::now(),
            vec![InstalledPackage {
                name: "hatos-test-pkg".to_owned(),
                epoch: 0,
                version: "1.0.0".to_owned(),
                release: "1.fc45".to_owned(),
                arch: "noarch".to_owned(),
            }],
            vec![AvailableUpdate {
                name: "hatos-test-pkg".to_owned(),
                current_version: Some("1.0.0-1.fc45".to_owned()),
                available_version: "1.0.1-1.fc45".to_owned(),
                arch: "noarch".to_owned(),
                repository: "hatos-test".to_owned(),
                advisory_id: Some("FEDORA-TEST-2026-0001".to_owned()),
                severity: Some(AdvisorySeverity::Important),
            }],
            vec![SecurityAdvisory {
                id: "FEDORA-TEST-2026-0001".to_owned(),
                title: "Test security fix".to_owned(),
                severity: AdvisorySeverity::Important,
                cves: vec!["CVE-2026-00001".to_owned()],
                packages: vec!["hatos-test-pkg-1.0.1-1.fc45.noarch".to_owned()],
                issued_at: None,
            }],
        );

        let peer = enroll_test_peer(&app, device_id, "fedora45-ws-01").await;
        let mut sync_req = build_test_sync_req(device_id, "fedora45-ws-01");
        sync_req.packages = Some(inv);
        sync_req.status.check_results.push(zorva_core::CheckResult {
            check_id: zorva_core::CheckId::parse("updates.security_pending").expect("id"),
            status: zorva_core::CheckStatus::Fail,
            mode: zorva_core::CheckMode::Report,
            enforcement: zorva_core::EnforcementOutcome::NotAttempted,
            summary: "1 security update pending".to_owned(),
            details: None,
            remediation_hint: Some("Run dnf5 upgrade --security".to_owned()),
            evaluated_at: Utc::now(),
            duration_ms: 2,
        });

        let sync_resp = test_sync(&app, peer, &sync_req).await;
        assert_eq!(sync_resp.status(), StatusCode::OK);

        // Device should be marked non-compliant due to unapplied security advisory.
        let get_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device_id}"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("get device");
        assert_eq!(get_resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(get_resp.into_body(), 1024 * 64)
            .await
            .expect("read body");
        let rec: DeviceRecord = serde_json::from_slice(&bytes).expect("parse device");
        assert!(!rec.status.compliant);
        assert_eq!(rec.status.package_summary.security_updates_count, 1);

        // Packages endpoint with security_only=true returns the advisory.
        let pkg_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/devices/{device_id}/packages?security_only=true"
                    ))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("get packages");
        assert_eq!(pkg_resp.status(), StatusCode::OK);
        let pkg_bytes = axum::body::to_bytes(pkg_resp.into_body(), 1024 * 64)
            .await
            .expect("read pkg body");
        let parsed: PackageInventory = serde_json::from_slice(&pkg_bytes).expect("parse pkg inv");
        assert_eq!(parsed.installed, Vec::<InstalledPackage>::new());
        assert_eq!(
            parsed.summary.updates_status,
            zorva_core::PackageDataStatus::Available
        );
        assert_eq!(
            parsed.summary.security_advisories_status,
            zorva_core::PackageDataStatus::Available
        );
        assert_eq!(parsed.security_advisories.len(), 1);
        assert_eq!(parsed.security_advisories[0].id, "FEDORA-TEST-2026-0001");
    }

    #[tokio::test]
    async fn sync_requires_tls_identity_even_with_legacy_headers() {
        let state = AppState::default();
        let app = build_router(state, &[]);
        let device_id = DeviceId::new();
        let sync_req = build_test_sync_req(device_id, "fedora45-ws-01");
        let peer = enroll_test_peer(&app, device_id, &sync_req.hostname).await;
        let request = Request::post("/api/v1/sync")
            .header("content-type", "application/json")
            .header("x-enrollment-token", "legacy-token")
            .header(
                "x-client-cert-fingerprint",
                peer.0.fingerprint.expect("fingerprint"),
            )
            .body(Body::from(
                serde_json::to_vec(&sync_req).expect("sync JSON"),
            ))
            .expect("request");
        let response = app.oneshot(request).await.expect("sync response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn sync_returns_verifiable_signed_bundle_with_monotonic_sequence() {
        let signing_key =
            Arc::new(PolicySigningKey::generate("api-k1").expect("generate signing key"));
        let state = AppState::in_memory_with_signing_key(None, signing_key);
        let app = build_router(state, &[]);
        let device_id = DeviceId::new();
        let peer = enroll_test_peer(&app, device_id, "fedora45-ws-02").await;

        let keys_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/policy-keys")
                    .body(Body::empty())
                    .expect("build keys request"),
            )
            .await
            .expect("fetch policy keys");
        assert_eq!(keys_resp.status(), StatusCode::OK);
        let keys_bytes = axum::body::to_bytes(keys_resp.into_body(), 1024 * 64)
            .await
            .expect("read keys body");
        let keys_payload: PolicyKeysResponse =
            serde_json::from_slice(&keys_bytes).expect("parse keys");
        let keyring =
            zorva_core::PolicyKeyRing::from_keys(&keys_payload.keys).expect("build keyring");

        let mut last_seq = 0;
        for expected_seq in [1_u64, 2_u64] {
            let sync_req = SyncRequest {
                device_id,
                hostname: "fedora45-ws-02".to_owned(),
                platform: Platform::Fedora,
                form_factor: FormFactor::Desktop,
                status: DeviceStatus {
                    os_version: "45".to_owned(),
                    compliant: true,
                    last_seen: Utc::now(),
                    last_contact: None,
                    package_summary: PackageSummary::default(),
                    facts: BTreeMap::new(),
                    policy_statuses: Vec::new(),
                    applied_policy_sequence: None,
                    tamper_events: Vec::new(),
                    reboot_required: false,
                    repo_audit: None,
                    flatpak_summary: None,
                    firmware_summary: None,
                    disk_encryption: None,
                    check_results: Vec::new(),
                    check_results_complete: None,
                    check_policy_fingerprint: None,
                    protection_state: None,
                    protection_summary: None,
                    mesh_state: None,
                    agent: None,
                    telemetry: None,
                    state: zorva_core::DeviceState::Stale,
                },
                packages: None,
                tamper_events: Vec::new(),
                flatpak: None,
                firmware: None,
                check_catalog: Vec::new(),
                protection_events: None,
                hash_list_version: None,
            };
            let resp = test_sync(&app, peer.clone(), &sync_req).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
                .await
                .expect("read sync body");
            let sync_resp: SyncResponse = serde_json::from_slice(&bytes).expect("parse sync");
            let bundle = sync_resp
                .signed_bundle
                .expect("sync response must carry signed_bundle");
            let verified = keyring
                .verify(&bundle, device_id, last_seq, Utc::now())
                .expect("verify bundle");
            assert_eq!(verified.sequence, expected_seq);
            last_seq = verified.sequence;
        }
    }

    #[tokio::test]
    async fn policy_key_rotation_exposes_old_and_new_keys() {
        let initial_key =
            Arc::new(PolicySigningKey::generate("api-k1").expect("generate initial key"));
        let state = AppState::in_memory_with_signing_key(None, initial_key);
        let rotated_key = PolicySigningKey::generate("api-k2").expect("generate rotated key");
        state.rotate_signing_key(rotated_key).await;

        let app = build_router(state, &[]);
        let keys_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/policy-keys")
                    .body(Body::empty())
                    .expect("build keys request"),
            )
            .await
            .expect("fetch policy keys");
        let keys_bytes = axum::body::to_bytes(keys_resp.into_body(), 1024 * 64)
            .await
            .expect("read keys body");
        let keys_payload: PolicyKeysResponse =
            serde_json::from_slice(&keys_bytes).expect("parse keys");
        let key_ids: Vec<&str> = keys_payload
            .keys
            .iter()
            .map(|k| k.key_id.as_str())
            .collect();
        assert_eq!(key_ids, vec!["api-k1", "api-k2"]);

        let device_id = DeviceId::new();
        let sync_req = SyncRequest {
            device_id,
            hostname: "fedora45-ws-03".to_owned(),
            platform: Platform::Fedora,
            form_factor: FormFactor::Desktop,
            status: DeviceStatus {
                os_version: "45".to_owned(),
                compliant: true,
                last_seen: Utc::now(),
                last_contact: None,
                package_summary: PackageSummary::default(),
                facts: BTreeMap::new(),
                policy_statuses: Vec::new(),
                applied_policy_sequence: None,
                tamper_events: Vec::new(),
                reboot_required: false,
                repo_audit: None,
                flatpak_summary: None,
                firmware_summary: None,
                disk_encryption: None,
                check_results: Vec::new(),
                check_results_complete: None,
                check_policy_fingerprint: None,
                protection_state: None,
                protection_summary: None,
                mesh_state: None,
                agent: None,
                telemetry: None,
                state: zorva_core::DeviceState::Stale,
            },
            packages: None,
            tamper_events: Vec::new(),
            flatpak: None,
            firmware: None,
            check_catalog: Vec::new(),
            protection_events: None,
            hash_list_version: None,
        };
        let peer = enroll_test_peer(&app, device_id, &sync_req.hostname).await;
        let resp = test_sync(&app, peer, &sync_req).await;
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .expect("read sync");
        let sync_resp: SyncResponse = serde_json::from_slice(&bytes).expect("parse sync");
        let bundle = sync_resp.signed_bundle.expect("signed bundle");
        assert_eq!(bundle.key_id, "api-k2");

        let keyring =
            zorva_core::PolicyKeyRing::from_keys(&keys_payload.keys).expect("build keyring");
        assert!(keyring.verify(&bundle, device_id, 0, Utc::now()).is_ok());
    }

    pub(crate) fn build_test_sync_req(device_id: DeviceId, hostname: &str) -> SyncRequest {
        SyncRequest {
            device_id,
            hostname: hostname.to_owned(),
            platform: Platform::Fedora,
            form_factor: FormFactor::Desktop,
            status: DeviceStatus {
                os_version: "45".to_owned(),
                compliant: true,
                last_seen: Utc::now(),
                last_contact: None,
                package_summary: PackageSummary::default(),
                facts: BTreeMap::new(),
                policy_statuses: Vec::new(),
                applied_policy_sequence: None,
                tamper_events: Vec::new(),
                reboot_required: false,
                repo_audit: None,
                flatpak_summary: None,
                firmware_summary: None,
                disk_encryption: None,
                check_results: Vec::new(),
                check_results_complete: None,
                check_policy_fingerprint: Some(zorva_core::check_policy_fingerprint(&[]).unwrap()),
                protection_state: None,
                protection_summary: None,
                mesh_state: None,
                agent: None,
                telemetry: None,
                state: zorva_core::DeviceState::Stale,
            },
            packages: None,
            tamper_events: Vec::new(),
            flatpak: None,
            firmware: None,
            check_catalog: Vec::new(),
            protection_events: None,
            hash_list_version: None,
        }
    }

    pub(crate) async fn enroll_test_peer(
        app: &Router,
        device_id: DeviceId,
        hostname: &str,
    ) -> ConnectInfo<tls::TlsPeer> {
        let identity = zorva_core::DeviceIdentityKey::generate(false).expect("test identity");
        let response = post_json(
            app,
            "/api/v1/enroll/csr",
            &CsrEnrollRequest {
                hostname: hostname.to_owned(),
                platform: Platform::Fedora,
                form_factor: FormFactor::Desktop,
                csr: identity.sign_csr(device_id),
                wireguard_pubkey_b64: None,
                wireguard_key_signature_b64: None,
            },
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("enrollment body");
        let enrolled: CsrEnrollResponse = serde_json::from_slice(&body).expect("enrollment");
        test_tls_peer(enrolled.certificate.fingerprint_sha256)
    }

    fn test_tls_peer(fingerprint: String) -> ConnectInfo<tls::TlsPeer> {
        ConnectInfo(tls::TlsPeer {
            fingerprint: Some(fingerprint),
        })
    }

    pub(crate) async fn test_sync(
        app: &Router,
        peer: ConnectInfo<tls::TlsPeer>,
        req: &SyncRequest,
    ) -> Response {
        post_json_with_peer(app, "/api/v1/sync", req, Some(peer)).await
    }

    /// Assigns a test policy matching the supplied results before a sync.
    pub(crate) async fn assign_test_result_policy(state: &AppState, req: &mut SyncRequest) {
        let mut spec = raw_device(&state.store, req.device_id).await.unwrap().spec;
        spec.checks = req
            .status
            .check_results
            .iter()
            .map(|result| zorva_core::ResolvedCheck {
                check_id: result.check_id.clone(),
                mode: result.mode,
                params: std::collections::BTreeMap::new(),
                auto_confirm: false,
                confirmed: false,
                opt_in_fix: false,
                settings_key: None,
                excepted_until: None,
            })
            .collect();
        req.status.check_policy_fingerprint =
            Some(zorva_core::check_policy_fingerprint(&spec.checks).unwrap());
        match &state.store {
            DeviceStore::Memory(mem) => {
                mem.write()
                    .await
                    .devices
                    .get_mut(&req.device_id)
                    .unwrap()
                    .record
                    .spec = spec;
            }
            DeviceStore::Postgres(pool) => {
                sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
                    .bind(req.device_id.as_uuid())
                    .bind(sqlx::types::Json(&spec))
                    .execute(pool)
                    .await
                    .unwrap();
            }
        }
    }

    pub(crate) async fn register_test_device(
        app: &Router,
        device_id: DeviceId,
        hostname: &str,
    ) -> ConnectInfo<tls::TlsPeer> {
        let peer = enroll_test_peer(app, device_id, hostname).await;
        let resp = test_sync(app, peer.clone(), &build_test_sync_req(device_id, hostname)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        peer
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "End-to-end single-use unenroll token and tamper-audit flow"
    )]
    async fn time_bound_unenroll_token_is_single_use_and_audits_tamper_attempts() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let device_id = DeviceId::new();
        register_test_device(&app, device_id, "fedora45-ws-unenroll").await;

        // Issue single-use token
        let issue_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/unenroll-token"))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .expect("build issue"),
            )
            .await
            .expect("issue token");
        assert_eq!(issue_resp.status(), StatusCode::CREATED);
        let issue_bytes = axum::body::to_bytes(issue_resp.into_body(), 1024 * 64)
            .await
            .expect("read issue");
        let issued: UnenrollTokenResponse =
            serde_json::from_slice(&issue_bytes).expect("parse token");

        // Wrong token is rejected with 403 and logged as tamper event
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/unenroll"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"token":"wrong-token"}"#))
                    .expect("build bad unenroll"),
            )
            .await
            .expect("bad unenroll");
        assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);

        // Valid token succeeds once
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/unenroll"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&UnenrollVerifyRequest {
                            token: issued.token.clone(),
                        })
                        .expect("serialize verify"),
                    ))
                    .expect("build ok unenroll"),
            )
            .await
            .expect("ok unenroll");
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let ok_bytes = axum::body::to_bytes(ok_resp.into_body(), 1024 * 64)
            .await
            .expect("read ok");
        let verified: UnenrollVerifyResponse =
            serde_json::from_slice(&ok_bytes).expect("parse verify");
        assert_eq!(verified.enrollment, EnrollmentState::Revoked);

        // Reusing the same token fails with 403 and logs another tamper event
        let reuse_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/unenroll"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&UnenrollVerifyRequest {
                            token: issued.token,
                        })
                        .expect("serialize reuse"),
                    ))
                    .expect("build reuse"),
            )
            .await
            .expect("reuse unenroll");
        assert_eq!(reuse_resp.status(), StatusCode::FORBIDDEN);

        // Tamper events are surfaced on GET /api/v1/devices/{id}/tamper-events
        let events_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device_id}/tamper-events"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("build tamper events"),
            )
            .await
            .expect("get tamper events");
        assert_eq!(events_resp.status(), StatusCode::OK);
        let events_bytes = axum::body::to_bytes(events_resp.into_body(), 1024 * 64)
            .await
            .expect("read events");
        let parsed: TamperEventsResponse =
            serde_json::from_slice(&events_bytes).expect("parse events");
        assert_eq!(parsed.events.len(), 2);
        assert!(
            parsed
                .events
                .iter()
                .all(|e| e.kind == TamperEventKind::InvalidUnenrollToken)
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_unenrollment_failure_does_not_consume_token() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let device_id = DeviceId::new();
        register_test_device(&app, device_id, "unenroll-atomic").await;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/unenroll-token"))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        let token: UnenrollTokenResponse = serde_json::from_slice(&body).unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL store required")
        };
        sqlx::query("CREATE FUNCTION zorva_test_reject_unenroll() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test failure'; END $$")
            .execute(pool).await.unwrap();
        let trigger = format!(
            "CREATE TRIGGER zorva_test_reject_unenroll BEFORE UPDATE OF enrollment ON devices FOR EACH ROW WHEN (OLD.id = '{device_id}'::uuid) EXECUTE FUNCTION zorva_test_reject_unenroll()"
        );
        // The only interpolated value is a generated UUID.
        sqlx::query(sqlx::AssertSqlSafe(trigger))
            .execute(pool)
            .await
            .unwrap();
        let verify = || {
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/devices/{device_id}/unenroll"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"token": token.token}).to_string(),
                ))
                .unwrap()
        };
        let failed = app.clone().oneshot(verify()).await.unwrap();
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let unused: bool =
            sqlx::query_scalar("SELECT used_at IS NULL FROM unenroll_tokens WHERE token_hash = $1")
                .bind(hash_token_hex(&token.token))
                .fetch_one(pool)
                .await
                .unwrap();
        assert!(unused);
        sqlx::query("DROP TRIGGER zorva_test_reject_unenroll ON devices")
            .execute(pool)
            .await
            .unwrap();
        let retried = app.oneshot(verify()).await.unwrap();
        assert_eq!(retried.status(), StatusCode::OK);
    }

    async fn post_json<T: serde::Serialize>(app: &Router, uri: &str, body: &T) -> Response {
        post_json_with_peer(app, uri, body, None).await
    }

    pub(crate) async fn post_json_with_peer<T: serde::Serialize>(
        app: &Router,
        uri: &str,
        body: &T,
        peer: Option<ConnectInfo<tls::TlsPeer>>,
    ) -> Response {
        let mut request = Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(body).expect("serialize")))
            .expect("build request");
        if let Some(peer) = peer {
            request.extensions_mut().insert(peer);
        }
        app.clone().oneshot(request).await.expect("call router")
    }

    #[tokio::test]
    async fn csr_enrollment_rotation_and_revocation_flow() {
        let state = AppState::in_memory(Some("bootstrap-tok".to_owned()));
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let device_id = DeviceId::new();
        let identity = zorva_core::DeviceIdentityKey::generate(true).expect("generate key");

        let enroll_request = |key: &zorva_core::DeviceIdentityKey| {
            Request::post("/api/v1/enroll/csr")
                .header("content-type", "application/json")
                .header("x-enrollment-token", "bootstrap-tok")
                .body(Body::from(
                    serde_json::to_vec(&CsrEnrollRequest {
                        hostname: "fedora45-tpm-01".to_owned(),
                        platform: Platform::Fedora,
                        form_factor: FormFactor::Desktop,
                        csr: key.sign_csr(device_id),
                        wireguard_pubkey_b64: None,
                        wireguard_key_signature_b64: None,
                    })
                    .expect("serialize csr"),
                ))
                .expect("build csr request")
        };
        let enroll_resp = app
            .clone()
            .oneshot(enroll_request(&identity))
            .await
            .expect("enroll");
        assert_eq!(enroll_resp.status(), StatusCode::CREATED);
        let enroll_bytes = axum::body::to_bytes(enroll_resp.into_body(), 1024 * 64)
            .await
            .expect("read enroll body");
        let enrolled: CsrEnrollResponse =
            serde_json::from_slice(&enroll_bytes).expect("parse enroll");
        assert_eq!(enrolled.enrollment, EnrollmentState::Enrolled);

        // Rotate cert via /api/v1/enroll/renew
        let new_identity = zorva_core::DeviceIdentityKey::generate(true).expect("generate rotated");
        let duplicate = app
            .clone()
            .oneshot(enroll_request(&new_identity))
            .await
            .expect("duplicate enrollment");
        assert_eq!(duplicate.status(), StatusCode::FORBIDDEN);
        let renewal = CertRenewRequest {
            current_fingerprint_sha256: enrolled.certificate.fingerprint_sha256.clone(),
            csr: new_identity.sign_csr(device_id),
        };
        let unauthenticated = post_json(&app, "/api/v1/enroll/renew", &renewal).await;
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
        let renew_resp = post_json_with_peer(
            &app,
            "/api/v1/enroll/renew",
            &renewal,
            Some(test_tls_peer(enrolled.certificate.fingerprint_sha256)),
        )
        .await;
        assert_eq!(renew_resp.status(), StatusCode::OK);
        let renew_bytes = axum::body::to_bytes(renew_resp.into_body(), 1024 * 64)
            .await
            .expect("read renew body");
        let renewed: CertRenewResponse = serde_json::from_slice(&renew_bytes).expect("parse renew");

        // Sync with rotated cert fingerprint succeeds
        let sync_req = build_test_sync_req(device_id, "fedora45-tpm-01");
        let peer = test_tls_peer(renewed.certificate.fingerprint_sha256);
        let sync_ok = test_sync(&app, peer.clone(), &sync_req).await;
        assert_eq!(sync_ok.status(), StatusCode::OK);

        // Revoke device -> subsequent sync must fail with 403 Forbidden
        let revoke_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/revoke"))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .expect("build revoke"),
            )
            .await
            .expect("call revoke");
        assert_eq!(revoke_resp.status(), StatusCode::OK);

        let sync_revoked = test_sync(&app, peer, &sync_req).await;
        assert_eq!(sync_revoked.status(), StatusCode::FORBIDDEN);
    }

    /// A code issued through the administrator API, with the bundle fields a device uses.
    struct IssuedTestCode {
        token: String,
        pin: String,
        code_id: String,
    }

    async fn issue_test_code(
        app: &Router,
        cookie: &str,
        csrf: &str,
        max_uses: u32,
        default_pack_id: Option<&str>,
    ) -> IssuedTestCode {
        let body = serde_json::json!({
            "max_uses": max_uses,
            "default_pack_id": default_pack_id,
            "api_url": "https://enrol.example.test",
        });
        let response = app
            .clone()
            .oneshot(
                Request::post("/api/v1/enrollment-codes")
                    .header("content-type", "application/json")
                    .header(header::COOKIE, cookie)
                    .header("x-csrf-token", csrf)
                    .body(Body::from(serde_json::to_vec(&body).expect("json")))
                    .expect("code request"),
            )
            .await
            .expect("issue code");
        assert_eq!(response.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("code body");
        let view: zorva_core::EnrollmentCodeView =
            serde_json::from_slice(&bytes).expect("code view");
        let compact = view.compact_code.expect("compact code on creation");
        let bundle = zorva_core::EnrollmentCodeBundle::decode_compact(&compact).expect("bundle");
        IssuedTestCode {
            token: bundle.token,
            pin: bundle.ca_fingerprint_sha256,
            code_id: view.code_id,
        }
    }

    fn code_enroll_request(
        device_id: DeviceId,
        identity: &zorva_core::DeviceIdentityKey,
        code: &IssuedTestCode,
    ) -> Request<Body> {
        Request::post("/api/v1/enroll/csr")
            .header("content-type", "application/json")
            .header("x-enrollment-token", &code.token)
            .header("x-enrollment-ca-pin", &code.pin)
            .header("x-enrollment-policy", "none")
            .body(Body::from(
                serde_json::to_vec(&CsrEnrollRequest {
                    hostname: "win11-pro-01".to_owned(),
                    platform: Platform::Windows,
                    form_factor: FormFactor::Desktop,
                    csr: identity.sign_csr(device_id),
                    wireguard_pubkey_b64: None,
                    wireguard_key_signature_b64: None,
                })
                .expect("serialize csr"),
            ))
            .expect("enroll request")
    }

    async fn enrolled_body(response: Response) -> CsrEnrollResponse {
        assert_eq!(response.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("enroll body");
        serde_json::from_slice(&bytes).expect("enroll response")
    }

    async fn device_count(state: &AppState) -> usize {
        match &state.store {
            DeviceStore::Memory(mem) => mem.read().await.devices.len(),
            DeviceStore::Postgres(_) => unreachable!("in-memory test state"),
        }
    }

    async fn expire_device_certificates(state: &AppState, device_id: DeviceId) {
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!("in-memory test state");
        };
        let mut guard = mem.write().await;
        for cert in guard.certificates.values_mut() {
            if cert.device_id == device_id {
                cert.not_after = Utc::now() - chrono::Duration::seconds(1);
            }
        }
    }

    #[tokio::test]
    async fn enrollment_code_cannot_enroll_a_second_device() {
        let state = AppState::in_memory(None);
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let code = issue_test_code(&app, &cookie, &csrf, 1, None).await;

        let first = DeviceId::new();
        let first_identity = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        let enrolled = app
            .clone()
            .oneshot(code_enroll_request(first, &first_identity, &code))
            .await
            .expect("first enrollment");
        assert_eq!(enrolled.status(), StatusCode::CREATED);

        let second = DeviceId::new();
        let second_identity = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        let reused = app
            .clone()
            .oneshot(code_enroll_request(second, &second_identity, &code))
            .await
            .expect("reused code");
        assert_eq!(reused.status(), StatusCode::FORBIDDEN);
        assert_eq!(device_count(&state).await, 1);
    }

    #[tokio::test]
    async fn same_identity_recovery_needs_a_fresh_code_and_preserves_the_record() {
        let state = AppState::in_memory(None);
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let code = issue_test_code(&app, &cookie, &csrf, 1, None).await;
        let device_id = DeviceId::new();
        let identity = zorva_core::DeviceIdentityKey::generate(false).expect("key");

        // The first response is treated as lost, so the device sends the same request again.
        let first = enrolled_body(
            app.clone()
                .oneshot(code_enroll_request(device_id, &identity, &code))
                .await
                .expect("first"),
        )
        .await;
        let reused = app
            .clone()
            .oneshot(code_enroll_request(device_id, &identity, &code))
            .await
            .unwrap();
        assert_eq!(reused.status(), StatusCode::FORBIDDEN);
        let fresh = issue_test_code(&app, &cookie, &csrf, 1, None).await;
        let retry = app
            .clone()
            .oneshot(code_enroll_request(device_id, &identity, &fresh))
            .await
            .expect("retry");
        assert_eq!(retry.status(), StatusCode::OK);
        let retried: CsrEnrollResponse = serde_json::from_slice(
            &axum::body::to_bytes(retry.into_body(), 64 * 1024)
                .await
                .expect("retry body"),
        )
        .expect("retry response");

        assert_eq!(device_count(&state).await, 1);
        assert_eq!(retried.enrollment, EnrollmentState::Enrolled);
        assert_ne!(
            retried.certificate.fingerprint_sha256,
            first.certificate.fingerprint_sha256
        );

        // The first code remains spent.
        let DeviceStore::Memory(mem) = &state.store else {
            unreachable!("in-memory test state");
        };
        let used = mem
            .read()
            .await
            .enrollment
            .codes
            .get(&code.code_id)
            .expect("code")
            .view
            .used_count;
        assert_eq!(used, 1);

        // Only the newest certificate can sync after the retry, and the retry keeps its records.
        let mut sync = build_test_sync_req(device_id, "win11-pro-01");
        sync.platform = Platform::Windows;
        assert_eq!(
            test_sync(
                &app,
                test_tls_peer(first.certificate.fingerprint_sha256),
                &sync
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        let ok = test_sync(
            &app,
            test_tls_peer(retried.certificate.fingerprint_sha256),
            &sync,
        )
        .await;
        assert_eq!(ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn different_identity_cannot_take_over_an_enrolled_device_id() {
        let state = AppState::in_memory(None);
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let code = issue_test_code(&app, &cookie, &csrf, 2, None).await;
        let device_id = DeviceId::new();
        let original = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        enrolled_body(
            app.clone()
                .oneshot(code_enroll_request(device_id, &original, &code))
                .await
                .expect("first"),
        )
        .await;

        let impostor = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        let takeover = app
            .clone()
            .oneshot(code_enroll_request(device_id, &impostor, &code))
            .await
            .expect("takeover");
        assert_eq!(takeover.status(), StatusCode::FORBIDDEN);
        assert_eq!(device_count(&state).await, 1);
    }

    #[tokio::test]
    async fn expired_certificate_blocks_sync_and_renewal_until_the_same_identity_reenrolls() {
        let state = AppState::in_memory(None);
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let code = issue_test_code(&app, &cookie, &csrf, 1, None).await;
        let device_id = DeviceId::new();
        let identity = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        let first = enrolled_body(
            app.clone()
                .oneshot(code_enroll_request(device_id, &identity, &code))
                .await
                .expect("first"),
        )
        .await;
        let old_peer = test_tls_peer(first.certificate.fingerprint_sha256.clone());
        expire_device_certificates(&state, device_id).await;

        let sync = build_test_sync_req(device_id, "win11-pro-01");
        assert_eq!(
            test_sync(&app, old_peer.clone(), &sync).await.status(),
            StatusCode::FORBIDDEN
        );
        let renewal = CertRenewRequest {
            current_fingerprint_sha256: first.certificate.fingerprint_sha256.clone(),
            csr: identity.sign_csr(device_id),
        };
        let renew =
            post_json_with_peer(&app, "/api/v1/enroll/renew", &renewal, Some(old_peer)).await;
        assert_eq!(renew.status(), StatusCode::FORBIDDEN);

        // Recovery keeps the identity and consumes a fresh code.
        let code = issue_test_code(&app, &cookie, &csrf, 1, None).await;
        let recovered = app
            .clone()
            .oneshot(code_enroll_request(device_id, &identity, &code))
            .await
            .expect("recovery");
        assert_eq!(recovered.status(), StatusCode::OK);
        let recovered: CsrEnrollResponse = serde_json::from_slice(
            &axum::body::to_bytes(recovered.into_body(), 64 * 1024)
                .await
                .expect("recovery body"),
        )
        .expect("recovery response");
        assert_eq!(
            test_sync(
                &app,
                test_tls_peer(recovered.certificate.fingerprint_sha256),
                &sync
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(device_count(&state).await, 1);
    }

    #[tokio::test]
    async fn revoked_device_cannot_reenroll_with_its_old_identity() {
        let state = AppState::in_memory(None);
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let code = issue_test_code(&app, &cookie, &csrf, 2, None).await;
        let device_id = DeviceId::new();
        let identity = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        enrolled_body(
            app.clone()
                .oneshot(code_enroll_request(device_id, &identity, &code))
                .await
                .expect("first"),
        )
        .await;
        let revoke = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/revoke"))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .expect("revoke request"),
            )
            .await
            .expect("revoke");
        assert_eq!(revoke.status(), StatusCode::OK);

        let retry = app
            .clone()
            .oneshot(code_enroll_request(device_id, &identity, &code))
            .await
            .expect("revoked retry");
        assert_eq!(retry.status(), StatusCode::FORBIDDEN);
        assert_eq!(device_count(&state).await, 1);
    }

    #[tokio::test]
    async fn deliberate_reenrollment_creates_a_new_record_and_keeps_the_revoked_one() {
        let state = AppState::in_memory(None);
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let first_code = issue_test_code(&app, &cookie, &csrf, 1, None).await;
        let old_device = DeviceId::new();
        let old_identity = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        let old = enrolled_body(
            app.clone()
                .oneshot(code_enroll_request(old_device, &old_identity, &first_code))
                .await
                .expect("first"),
        )
        .await;
        let revoke = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{old_device}/revoke"))
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .expect("revoke request"),
            )
            .await
            .expect("revoke");
        assert_eq!(revoke.status(), StatusCode::OK);

        let second_code = issue_test_code(&app, &cookie, &csrf, 1, None).await;
        let new_device = DeviceId::new();
        let new_identity = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        let fresh = enrolled_body(
            app.clone()
                .oneshot(code_enroll_request(new_device, &new_identity, &second_code))
                .await
                .expect("reenroll"),
        )
        .await;
        assert_eq!(device_count(&state).await, 2);

        let mut sync = build_test_sync_req(new_device, "win11-pro-01");
        sync.platform = Platform::Windows;
        assert_eq!(
            test_sync(
                &app,
                test_tls_peer(fresh.certificate.fingerprint_sha256),
                &sync
            )
            .await
            .status(),
            StatusCode::OK
        );
        let old_sync = build_test_sync_req(old_device, "win11-pro-01");
        assert_eq!(
            test_sync(
                &app,
                test_tls_peer(old.certificate.fingerprint_sha256),
                &old_sync
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn sync_and_renewal_reject_a_certificate_bound_to_another_device() {
        let state = AppState::in_memory(None);
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let code = issue_test_code(&app, &cookie, &csrf, 2, None).await;
        let device_a = DeviceId::new();
        let identity_a = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        enrolled_body(
            app.clone()
                .oneshot(code_enroll_request(device_a, &identity_a, &code))
                .await
                .expect("a"),
        )
        .await;
        let device_b = DeviceId::new();
        let identity_b = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        let b = enrolled_body(
            app.clone()
                .oneshot(code_enroll_request(device_b, &identity_b, &code))
                .await
                .expect("b"),
        )
        .await;
        let b_peer = test_tls_peer(b.certificate.fingerprint_sha256.clone());

        // B's certificate presents a sync for device A. The server must refuse it.
        let spoofed = build_test_sync_req(device_a, "win11-pro-01");
        assert_eq!(
            test_sync(&app, b_peer.clone(), &spoofed).await.status(),
            StatusCode::FORBIDDEN
        );

        // B's certificate cannot renew a certificate for device A either.
        let renewal = CertRenewRequest {
            current_fingerprint_sha256: b.certificate.fingerprint_sha256.clone(),
            csr: identity_a.sign_csr(device_a),
        };
        let renew = post_json_with_peer(&app, "/api/v1/enroll/renew", &renewal, Some(b_peer)).await;
        assert_eq!(renew.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn preview_describes_the_code_without_redeeming_it() {
        let state = AppState::in_memory(None);
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let code = issue_test_code(&app, &cookie, &csrf, 1, Some("essentials")).await;

        let preview_request = || {
            Request::post("/api/v1/enroll/preview")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&zorva_core::EnrollmentPreviewRequest {
                        token: code.token.clone(),
                        ca_fingerprint_sha256: code.pin.clone(),
                    })
                    .expect("json"),
                ))
                .expect("preview request")
        };
        let response = app
            .clone()
            .oneshot(preview_request())
            .await
            .expect("preview");
        assert_eq!(response.status(), StatusCode::OK);
        let preview: zorva_core::EnrollmentPreview = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("preview body"),
        )
        .expect("preview view");
        assert_eq!(preview.ca_fingerprint_sha256, code.pin);
        assert_eq!(preview.uses_remaining, 1);
        assert_ne!(preview.policy_key_ids, Vec::<String>::new());
        let pack = preview.default_pack.expect("default pack");
        assert_eq!(pack.pack_id, "essentials");
        assert!(pack.check_count > 0);
        assert_eq!(
            pack.checks.len(),
            (pack.check_count as usize).min(zorva_core::ENROLLMENT_PREVIEW_MAX_CHECKS)
        );

        // Previewing does not use the code, so the device can still enroll with it.
        let again = app.clone().oneshot(preview_request()).await.expect("again");
        assert_eq!(again.status(), StatusCode::OK);
        let device = DeviceId::new();
        let identity = zorva_core::DeviceIdentityKey::generate(false).expect("key");
        let unconfirmed = app
            .clone()
            .oneshot(code_enroll_request(device, &identity, &code))
            .await
            .unwrap();
        assert_eq!(unconfirmed.status(), StatusCode::FORBIDDEN);
        let mut reviewed = code_enroll_request(device, &identity, &code);
        reviewed
            .headers_mut()
            .insert("x-enrollment-policy", pack.fingerprint.parse().unwrap());
        enrolled_body(app.clone().oneshot(reviewed).await.unwrap()).await;

        // Once the code is used up, the preview refuses it.
        let exhausted = app
            .clone()
            .oneshot(preview_request())
            .await
            .expect("exhausted");
        assert_eq!(exhausted.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn preview_rejects_a_wrong_ca_pin_and_an_unknown_code() {
        let state = AppState::in_memory(None);
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let code = issue_test_code(&app, &cookie, &csrf, 1, None).await;
        let wrong_pin = post_json(
            &app,
            "/api/v1/enroll/preview",
            &zorva_core::EnrollmentPreviewRequest {
                token: code.token.clone(),
                ca_fingerprint_sha256: "00".repeat(32),
            },
        )
        .await;
        assert_eq!(wrong_pin.status(), StatusCode::FORBIDDEN);
        let unknown = post_json(
            &app,
            "/api/v1/enroll/preview",
            &zorva_core::EnrollmentPreviewRequest {
                token: "not-a-real-token".to_owned(),
                ca_fingerprint_sha256: code.pin.clone(),
            },
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Exercises HTTPS readiness, authenticated event sync, retries and administrator reads"
    )]
    async fn https_sync_requires_enrolled_tls_identity() {
        let state = AppState::default();
        let (cookie, _) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let server_key = zorva_core::DeviceIdentityKey::generate(false).expect("server key");
        let server_public_key =
            verify_device_csr(&server_key.sign_csr(DeviceId::new())).expect("server public key");
        let server_cert = state
            .device_ca
            .issue_localhost_server_cert(&server_public_key)
            .expect("server certificate");
        let tls_config = build_tls_server_config(
            &state.device_ca,
            &server_cert,
            &server_key.pkcs8_pem(),
            false,
        )
        .expect("HTTPS config");
        let root = reqwest::Certificate::from_pem(state.device_ca.ca_cert_pem().as_bytes())
            .expect("CA certificate");

        let key = zorva_core::DeviceIdentityKey::generate(false).expect("device key");
        let id = DeviceId::new();
        let public_key = verify_device_csr(&key.sign_csr(id)).expect("device public key");
        let certificate = state
            .device_ca
            .issue_client_cert(id, &public_key, 3600)
            .expect("device certificate");
        store_device_cert(&state.store, id, &certificate, false, None)
            .await
            .expect("store certificate");
        let identity = reqwest::Identity::from_pem(
            format!("{}\n{}", certificate.cert_pem, key.pkcs8_pem()).as_bytes(),
        )
        .expect("client identity");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test API");
        let port = listener.local_addr().expect("test API address").port();
        let server = tokio::spawn(async move {
            axum::serve(
                tls::TlsListener::new(listener, tls_config),
                build_router(state, &[]).into_make_service_with_connect_info::<tls::TlsPeer>(),
            )
            .await
        });

        let http = || {
            reqwest::Client::builder()
                .use_rustls_tls()
                .no_proxy()
                .add_root_certificate(root.clone())
                .timeout(Duration::from_secs(5))
        };
        let base_url = format!("https://localhost:{port}");
        let anonymous = http().build().expect("anonymous HTTPS client");
        assert_eq!(
            anonymous
                .get(format!("{base_url}/readyz"))
                .send()
                .await
                .expect("HTTPS readiness")
                .status(),
            StatusCode::OK
        );
        let sync_url = format!("{base_url}/api/v1/sync");
        let mut request = build_test_sync_req(id, "tls-vm");
        request.protection_events = Some(
            serde_json::from_value(serde_json::json!({
                "next_cursor": 1,
                "events": [{
                    "id": Uuid::new_v4(),
                    "kind": "file_quarantined",
                    "severity": "high",
                    "summary": "Quarantined test fixture",
                    "target": "/var/lib/zorva/synthetic-test.txt",
                    "rule_name": null,
                    "occurred_at": "2026-12-01T00:00:00Z"
                }]
            }))
            .expect("test page"),
        );
        let response = anonymous
            .post(&sync_url)
            .json(&request)
            .send()
            .await
            .expect("anonymous sync response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let device = http()
            .identity(identity)
            .build()
            .expect("device HTTPS client");
        for _ in 0..2 {
            let response = device
                .post(&sync_url)
                .json(&request)
                .send()
                .await
                .expect("authenticated sync");
            assert_eq!(response.status(), StatusCode::OK);
            let response: SyncResponse = response.json().await.expect("read signed response");
            assert!(response.signed_bundle.is_some());
            assert_eq!(response.protection_events_ack, Some(1));
        }
        let events: Vec<zorva_core::ProtectionEvent> = anonymous
            .get(format!("{base_url}/api/v1/devices/{id}/protection/events"))
            .header(header::COOKIE, cookie)
            .send()
            .await
            .expect("read events as admin")
            .error_for_status()
            .expect("event list status")
            .json()
            .await
            .expect("decode events");
        assert_eq!(events, request.protection_events.expect("sent page").events);
        server.abort();
    }

    #[tokio::test]
    async fn real_rustls_mtls_handshake_accepts_device_ca_client_cert() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let ca = DeviceCa::generate().expect("generate CA");
        let server_key = zorva_core::DeviceIdentityKey::generate(false).expect("server key");
        let server_csr = server_key.sign_csr(DeviceId::new());
        let server_pub = verify_device_csr(&server_csr).expect("server pub");
        let server_cert_pem = ca
            .issue_localhost_server_cert(&server_pub)
            .expect("server cert");

        let server_cfg = build_mtls_server_config(&ca, &server_cert_pem, &server_key.pkcs8_pem())
            .expect("build mTLS server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        let client_key = zorva_core::DeviceIdentityKey::generate(true).expect("client key");
        let client_id = DeviceId::new();
        let client_pub = verify_device_csr(&client_key.sign_csr(client_id)).expect("client pub");
        let client_bundle = ca
            .issue_client_cert(client_id, &client_pub, 3600)
            .expect("client cert");

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca.ca_cert_der().to_vec()))
            .expect("add root");
        let client_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(client_bundle.cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .expect("parse client cert");
        let client_priv = PrivateKeyDer::from_pem_slice(client_key.pkcs8_pem().as_bytes())
            .expect("parse client key");
        let client_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_priv)
            .expect("client auth cert");
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("tls accept");
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.expect("read ping");
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.expect("write pong");
            tls.shutdown().await.expect("shutdown");
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let server_name = rustls_pki_types::ServerName::try_from("localhost").expect("server name");
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .expect("tls connect");
        tls.write_all(b"ping").await.expect("write ping");
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.expect("read pong");
        assert_eq!(&buf, b"pong");
        server_task.await.expect("server task");
    }

    #[tokio::test]
    async fn invalid_device_id_returns_rfc9457_problem_details() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/devices/not-a-uuid")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("call router");

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/problem+json"))
        );
    }

    #[tokio::test]
    async fn viewer_role_cannot_mutate_and_receives_problem_details() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;

        let read = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/packs")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("build request"),
            )
            .await
            .expect("read packs");
        assert_eq!(read.status(), StatusCode::OK);

        let denied = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/packs")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "id": "viewer-pack",
                            "name": "Viewer",
                            "description": "denied",
                            "entries": []
                        })
                        .to_string(),
                    ))
                    .expect("build request"),
            )
            .await
            .expect("denied write");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            denied.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/problem+json"))
        );
        let body = axum::body::to_bytes(denied.into_body(), 16 * 1024)
            .await
            .expect("problem body");
        let problem: serde_json::Value = serde_json::from_slice(&body).expect("problem json");
        assert_eq!(problem["status"], 403);
        assert_eq!(
            problem["detail"],
            "viewer role cannot perform state-changing actions"
        );
    }

    #[tokio::test]
    async fn recovery_key_escrow_encrypts_and_audits_reveals() {
        assert_recovery_key_escrow_audits_session(AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_recovery_key_escrow_audits_session() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        assert_recovery_key_escrow_audits_session(state).await;
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exercises the complete escrow and audit flow"
    )]
    async fn assert_recovery_key_escrow_audits_session(state: AppState) {
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let me = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let me_body = axum::body::to_bytes(me.into_body(), 16 * 1024)
            .await
            .unwrap();
        let session: zorva_core::AdminSessionInfo = serde_json::from_slice(&me_body).unwrap();
        let device_id = DeviceId::new();
        register_test_device(&app, device_id, "luks-host").await;

        let secret = "999111-222333-444555-666777";
        let escrow_req = EscrowRecoveryKeyRequest {
            key_id: "mdm-recovery-1".to_owned(),
            volume_path: "/dev/nvme0n1p3".to_owned(),
            backend: EncryptionBackend::Luks2,
            recovery_key: secret.to_owned(),
        };
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/recovery-keys"))
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::to_vec(&escrow_req).expect("serialize escrow"),
                    ))
                    .expect("build escrow request"),
            )
            .await
            .expect("call escrow");
        assert_eq!(resp.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
            .await
            .expect("read escrow body");
        let escrow_resp: EscrowRecoveryKeyResponse =
            serde_json::from_slice(&bytes).expect("parse escrow");

        if let DeviceStore::Memory(mem) = &state.store {
            let guard = mem.read().await;
            let stored = guard
                .recovery_key_escrows
                .get(&escrow_resp.escrow_id)
                .expect("stored escrow");
            assert_ne!(stored.sealed_key, secret);
        }

        let reveal_req = RevealRecoveryKeyRequest {
            actor: "secops@example.com".to_owned(),
            reason: "INC-4521 laptop unlock".to_owned(),
        };
        let reveal_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/api/v1/devices/{device_id}/recovery-keys/{}/reveal",
                        escrow_resp.escrow_id
                    ))
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::to_vec(&reveal_req).expect("serialize reveal"),
                    ))
                    .expect("build reveal request"),
            )
            .await
            .expect("call reveal");
        assert_eq!(reveal_resp.status(), StatusCode::OK);
        let reveal_bytes = axum::body::to_bytes(reveal_resp.into_body(), 1024 * 64)
            .await
            .expect("read reveal body");
        let revealed: RevealRecoveryKeyResponse =
            serde_json::from_slice(&reveal_bytes).expect("parse reveal");
        assert_eq!(revealed.recovery_key, secret);

        let audit_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device_id}/recovery-keys/audit"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("build audit request"),
            )
            .await
            .expect("call audit");
        assert_eq!(audit_resp.status(), StatusCode::OK);
        let audit_bytes = axum::body::to_bytes(audit_resp.into_body(), 1024 * 64)
            .await
            .expect("read audit body");
        let events: Vec<RecoveryKeyAuditEvent> =
            serde_json::from_slice(&audit_bytes).expect("parse audit");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].actor, session.user.email);
        assert_ne!(events[0].actor, reveal_req.actor);
        assert_eq!(events[0].reason, "INC-4521 laptop unlock");
    }

    pub(crate) async fn create_test_admin_session(
        state: &AppState,
        role: zorva_core::AdminRole,
    ) -> (String, String) {
        let raw_token = generate_random_token().expect("token");
        let csrf = generate_random_token().expect("csrf");
        let uid = uuid::Uuid::new_v4();
        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            let user = zorva_core::AdminUser {
                id: uid,
                email: format!("{uid}@test.local"),
                display_name: "Test Admin".to_owned(),
                role,
                created_at: Utc::now(),
            };
            guard.admin_auth.users.insert(uid, user);
            guard.admin_auth.sessions.insert(
                hash_token_hex(&raw_token),
                admin_auth::StoredSession {
                    user_id: uid,
                    tenant_id: tenancy::DEFAULT_TENANT_ID,
                    csrf_token: csrf.clone(),
                    expires_at: Utc::now() + ChronoDuration::minutes(30),
                },
            );
        } else if let DeviceStore::Postgres(pool) = &state.store {
            sqlx::query("INSERT INTO admin_users (id, email, display_name, role, created_at) VALUES ($1, $2, 'Test Admin', $3, now())")
                .bind(uid).bind(format!("{uid}@test.local")).bind(role.as_str())
                .execute(pool).await.expect("insert test admin");
            sqlx::query("INSERT INTO tenant_memberships (tenant_id, user_id, role, created_at) VALUES ($1, $2, $3, now()) ON CONFLICT (tenant_id, user_id) DO NOTHING")
                .bind(tenancy::DEFAULT_TENANT_ID).bind(uid).bind(role.as_str())
                .execute(pool).await.expect("insert test admin membership");
            sqlx::query("INSERT INTO admin_sessions (session_token_hash, user_id, csrf_token, expires_at, created_at) VALUES ($1, $2, $3, now() + interval '30 minutes', now())")
                .bind(hash_token_hex(&raw_token)).bind(uid).bind(&csrf)
                .execute(pool).await.expect("insert test admin session");
        }
        (
            format!("{}={raw_token}", admin_auth::SESSION_COOKIE_NAME),
            csrf,
        )
    }

    #[tokio::test]
    async fn admin_endpoints_require_session_and_enforce_viewer_rbac() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let device_id = DeviceId::new();
        register_test_device(&app, device_id, "rbac-host").await;

        // Every admin route in route_classification rejects unauthenticated callers with 401.
        for (path, zone) in route_classification() {
            if *zone != RouteZone::Admin {
                continue;
            }
            let uri = path
                .replace("{id}", &device_id.to_string())
                .replace("{escrow_id}", "missing");
            let method = if path.ends_with("/logout")
                || path.contains("/role")
                || path.ends_with("/recovery-keys")
                || path.ends_with("/reveal")
                || path.ends_with("/unenroll-token")
                || path.ends_with("/revoke")
                || path.contains("/register/")
            {
                "POST"
            } else {
                "GET"
            };
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(&uri)
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("call");
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "route {uri}");
        }

        // Viewer can GET /api/v1/devices but receives 403 on state-changing POST.
        let (viewer_cookie, viewer_csrf) =
            create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let get_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/devices")
                    .header(header::COOKIE, &viewer_cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(get_ok.status(), StatusCode::OK);

        let post_forbidden = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{device_id}/revoke"))
                    .header(header::COOKIE, &viewer_cookie)
                    .header("x-csrf-token", &viewer_csrf)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(post_forbidden.status(), StatusCode::FORBIDDEN);
    }

    async fn check_last_owner_guards(state: &AppState) {
        async fn owner_id(app: &Router, cookie: &str) -> uuid::Uuid {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/auth/me")
                        .header(header::COOKIE, cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = axum::body::to_bytes(response.into_body(), 16 * 1024)
                .await
                .unwrap();
            let session: zorva_core::AdminSessionInfo = serde_json::from_slice(&body).unwrap();
            session.user.id
        }
        fn demote(cookie: &str, csrf: &str, target: uuid::Uuid) -> Request<Body> {
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/users/{target}/role"))
                .header(header::COOKIE, cookie)
                .header("x-csrf-token", csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"role":"viewer"}"#))
                .unwrap()
        }
        let (first_cookie, first_csrf) =
            create_test_admin_session(state, zorva_core::AdminRole::Owner).await;
        let app = build_router(state.clone(), &[]);
        let first = owner_id(&app, &first_cookie).await;
        let denied = app
            .clone()
            .oneshot(demote(&first_cookie, &first_csrf, first))
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            denied.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let (second_cookie, second_csrf) =
            create_test_admin_session(state, zorva_core::AdminRole::Owner).await;
        let second = owner_id(&app, &second_cookie).await;
        let (a, b) = tokio::join!(
            app.clone()
                .oneshot(demote(&first_cookie, &first_csrf, second)),
            app.clone()
                .oneshot(demote(&second_cookie, &second_csrf, first)),
        );
        let mut statuses = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 403]);
        match &state.store {
            DeviceStore::Memory(mem) => assert_eq!(
                mem.read()
                    .await
                    .admin_auth
                    .users
                    .values()
                    .filter(|user| user.role == zorva_core::AdminRole::Owner)
                    .count(),
                1
            ),
            DeviceStore::Postgres(pool) => {
                let owners: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM admin_users WHERE role = 'owner'")
                        .fetch_one(pool)
                        .await
                        .unwrap();
                assert_eq!(owners, 1);
            }
        }
        let audit_count = match &state.store {
            DeviceStore::Memory(mem) => mem.read().await.admin_auth.audit_events.iter().filter(|event| event.action == "role_change" && event.outcome == "success").count(),
            DeviceStore::Postgres(pool) => usize::try_from(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM admin_audit_events WHERE action = 'role_change' AND outcome = 'success'")
                .fetch_one(pool).await.unwrap()).unwrap(),
        };
        assert_eq!(audit_count, 1);
    }

    #[tokio::test]
    async fn role_changes_keep_a_current_owner_in_memory() {
        check_last_owner_guards(&AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_role_changes_keep_a_current_owner() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        check_last_owner_guards(&state).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_role_change_rolls_back_when_audit_fails() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").unwrap();
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let _ = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("expected PostgreSQL")
        };
        let target: uuid::Uuid =
            sqlx::query_scalar("SELECT id FROM admin_users WHERE role = 'viewer' LIMIT 1")
                .fetch_one(pool)
                .await
                .unwrap();
        sqlx::query("CREATE FUNCTION test_reject_role_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action = 'role_change' THEN RAISE EXCEPTION 'fixture'; END IF; RETURN NEW; END $$")
            .execute(pool).await.unwrap();
        sqlx::query("CREATE TRIGGER test_reject_role_audit BEFORE INSERT ON admin_audit_events FOR EACH ROW EXECUTE FUNCTION test_reject_role_audit()")
            .execute(pool).await.unwrap();
        let response = build_router(state.clone(), &[])
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/admin/users/{target}/role"))
                    .header(header::COOKIE, cookie)
                    .header("x-csrf-token", csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"role":"admin"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let role: String = sqlx::query_scalar("SELECT role FROM admin_users WHERE id = $1")
            .bind(target)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(role, "viewer");
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM admin_audit_events WHERE action = 'role_change'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(audit_count, 0);
        sqlx::query("DROP TRIGGER test_reject_role_audit ON admin_audit_events")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("DROP FUNCTION test_reject_role_audit()")
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn first_admin_bootstrap_is_single_use_and_creates_owner() {
        let state = AppState::default();
        let token = ensure_bootstrap_token(&state)
            .await
            .expect("bootstrap")
            .expect("token");
        let another_token = ensure_bootstrap_token(&state)
            .await
            .expect("bootstrap")
            .expect("second token");
        let app = build_router(state.clone(), &[]);

        let pubkey_b64 = PolicySigningKey::generate("owner-passkey")
            .expect("key")
            .public_key()
            .public_key_b64;
        let req = zorva_core::BootstrapCompleteRequest {
            token: token.clone(),
            email: "owner@example.com".to_owned(),
            display_name: "Owner".to_owned(),
            credential_id: "cred-owner-1".to_owned(),
            public_key_b64: pubkey_b64,
            label: Some("YubiKey".to_owned()),
        };

        let first = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(first.status(), StatusCode::CREATED);
        assert!(first.headers().contains_key(header::SET_COOKIE));
        let DeviceStore::Memory(mem) = &state.store else {
            panic!("expected memory store")
        };
        assert_eq!(
            mem.read()
                .await
                .admin_auth
                .audit_events
                .iter()
                .filter(|event| event.action == "bootstrap" && event.outcome == "success")
                .count(),
            1
        );

        // Reuse must fail with 401.
        let second = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&req).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(second.status(), StatusCode::UNAUTHORIZED);
        let mut another_request = req;
        another_request.token = another_token;
        another_request.email = "other@example.com".into();
        let another = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/bootstrap")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&another_request).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(another.status(), StatusCode::UNAUTHORIZED);
        assert!(
            ensure_bootstrap_token(&state)
                .await
                .expect("check")
                .is_none()
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(
        clippy::too_many_lines,
        reason = "tests bootstrap failure and retry across the full transaction"
    )]
    async fn postgres_bootstrap_failure_rolls_back_and_closes_after_first_admin() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let control = PgPool::connect(&url).await.unwrap();
        let schema = format!("zorva_bootstrap_test_{}", Uuid::new_v4().simple());
        // The schema name contains only a fixed prefix and a generated UUID.
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(&control)
            .await
            .unwrap();
        let mut scoped_url = reqwest::Url::parse(&url).unwrap();
        scoped_url
            .query_pairs_mut()
            .append_pair("options", &format!("-csearch_path={schema}"));
        let state = AppState::connect_postgres(scoped_url.as_str(), None, None, None)
            .await
            .unwrap();
        let first_token = ensure_bootstrap_token(&state).await.unwrap().unwrap();
        let second_token = ensure_bootstrap_token(&state).await.unwrap().unwrap();
        let app = build_router(state.clone(), &[]);
        let request = zorva_core::BootstrapCompleteRequest {
            token: first_token.clone(),
            email: "owner@example.test".into(),
            display_name: "Owner".into(),
            credential_id: "owner-credential".into(),
            public_key_b64: "test-key".into(),
            label: None,
        };
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL store required")
        };
        sqlx::query("CREATE FUNCTION zorva_test_reject_passkey() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test failure'; END $$")
            .execute(pool).await.unwrap();
        sqlx::query("CREATE TRIGGER zorva_test_reject_passkey BEFORE INSERT ON admin_passkeys FOR EACH ROW EXECUTE FUNCTION zorva_test_reject_passkey()")
            .execute(pool).await.unwrap();
        let submit = |req: &zorva_core::BootstrapCompleteRequest| {
            Request::builder()
                .method("POST")
                .uri("/api/v1/auth/bootstrap")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(req).unwrap()))
                .unwrap()
        };
        let failed = app.clone().oneshot(submit(&request)).await.unwrap();
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let unused: bool = sqlx::query_scalar(
            "SELECT used_at IS NULL FROM admin_bootstrap_tokens WHERE token_hash = $1",
        )
        .bind(hash_token_hex(&first_token))
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(unused);
        let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_users")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(admins, 0);
        sqlx::query("DROP TRIGGER zorva_test_reject_passkey ON admin_passkeys")
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("CREATE FUNCTION zorva_test_reject_bootstrap_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test failure'; END $$")
            .execute(pool).await.unwrap();
        sqlx::query("CREATE TRIGGER zorva_test_reject_bootstrap_audit BEFORE INSERT ON admin_audit_events FOR EACH ROW EXECUTE FUNCTION zorva_test_reject_bootstrap_audit()")
            .execute(pool).await.unwrap();
        let failed = app.clone().oneshot(submit(&request)).await.unwrap();
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let unused: bool = sqlx::query_scalar(
            "SELECT used_at IS NULL FROM admin_bootstrap_tokens WHERE token_hash = $1",
        )
        .bind(hash_token_hex(&first_token))
        .fetch_one(pool)
        .await
        .unwrap();
        assert!(unused);
        let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_users")
            .fetch_one(pool)
            .await
            .unwrap();
        let keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_passkeys")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!((admins, keys), (0, 0));
        sqlx::query("DROP TRIGGER zorva_test_reject_bootstrap_audit ON admin_audit_events")
            .execute(pool)
            .await
            .unwrap();
        let success = app.clone().oneshot(submit(&request)).await.unwrap();
        assert_eq!(success.status(), StatusCode::CREATED);
        let audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM admin_audit_events WHERE action = 'bootstrap' AND outcome = 'success'")
            .fetch_one(pool).await.unwrap();
        assert_eq!(audits, 1);
        let mut other = request;
        other.token = second_token;
        other.email = "other@example.test".into();
        other.credential_id = "other-credential".into();
        let denied = app.oneshot(submit(&other)).await.unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
            .execute(&control)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "tests the complete OIDC browser callback flow"
    )]
    async fn oidc_login_against_mock_provider_creates_session() {
        use base64::Engine as _;
        let key = Arc::new(crate::oidc_verify::test_support::TestEd25519OidcKey::generate("k1"));
        let seen_verifier = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let expected_nonce = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let issuer_cell = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let captured = seen_verifier.clone();
        let nonce_for_token = expected_nonce.clone();
        let issuer_for_token = issuer_cell.clone();
        let key_for_token = Arc::clone(&key);
        let key_for_jwks = Arc::clone(&key);
        let mock_app = Router::new()
            .route(
                "/jwks",
                get(move || {
                    let key_for_jwks = Arc::clone(&key_for_jwks);
                    async move { Json(key_for_jwks.jwks()) }
                }),
            )
            .route(
                "/token",
                post(
                    move |axum::extract::Form(form): axum::extract::Form<
                        std::collections::HashMap<String, String>,
                    >| {
                        let captured = captured.clone();
                        let nonce_for_token = nonce_for_token.clone();
                        let issuer_for_token = issuer_for_token.clone();
                        let key_for_token = Arc::clone(&key_for_token);
                        async move {
                            *captured.lock().unwrap() = form.get("code_verifier").cloned();
                            let now = Utc::now().timestamp();
                            let id_token = key_for_token.sign_jwt(&serde_json::json!({
                                "iss": issuer_for_token.lock().unwrap().clone(),
                                "sub": "sso-sub-1",
                                "aud": "mdm + & client",
                                "exp": now + 300,
                                "iat": now,
                                "nonce": nonce_for_token.lock().unwrap().clone(),
                                "email": "sso-admin@example.com",
                                "email_verified": true,
                            }));
                            Json(serde_json::json!({
                                "access_token": "tok-123",
                                "id_token": id_token
                            }))
                        }
                    },
                ),
            )
            .route(
                "/userinfo",
                get(|| async {
                    Json(serde_json::json!({
                        "sub": "sso-sub-1",
                        "email": "sso-admin@example.com",
                        "email_verified": true,
                        "name": "SSO Admin"
                    }))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        *issuer_cell.lock().unwrap() = format!("http://{addr}");
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let state = AppState::in_memory_with_oidc(OidcConfig {
            client_id: "mdm + & client".to_owned(),
            client_secret: "secret".to_owned(),
            auth_url: format!("http://{addr}/auth?tenant=one%20two"),
            token_url: format!("http://{addr}/token"),
            userinfo_url: format!("http://{addr}/userinfo"),
            redirect_uri: "https://mdm.example.com/api/v1/auth/oidc/callback?foo=1&bar=2"
                .to_owned(),
            issuer: Some(format!("http://{addr}")),
            jwks_url: Some(format!("http://{addr}/jwks")),
        });
        let _ = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let app = build_router(state, &[]);

        let start = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/oidc/login")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(start.status(), StatusCode::OK);
        let set_cookie = start.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(set_cookie.contains("HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600"));
        assert_eq!(start.headers()[header::CACHE_CONTROL], "no-store");
        let state_cookie = start.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let start_val: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(start.into_body(), 16 * 1024)
                .await
                .expect("body"),
        )
        .expect("json");
        let state_nonce = start_val["state"].as_str().expect("state");
        let authorize_url =
            reqwest::Url::parse(start_val["authorize_url"].as_str().unwrap()).unwrap();
        let params: std::collections::HashMap<_, _> =
            authorize_url.query_pairs().into_owned().collect();
        assert_eq!(params.get("tenant").unwrap(), "one two");
        assert_eq!(params.get("response_type").unwrap(), "code");
        assert_eq!(params.get("client_id").unwrap(), "mdm + & client");
        assert_eq!(
            params.get("redirect_uri").unwrap(),
            "https://mdm.example.com/api/v1/auth/oidc/callback?foo=1&bar=2"
        );
        assert_eq!(params.get("scope").unwrap(), "openid email profile");
        assert_eq!(params.get("state").unwrap(), state_nonce);
        assert_eq!(params.get("code_challenge_method").unwrap(), "S256");
        *expected_nonce.lock().unwrap() = params.get("nonce").expect("nonce param").clone();

        let missing_cookie = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/auth/oidc/callback?code=abc&state={state_nonce}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_cookie.status(), StatusCode::UNAUTHORIZED);
        for cookie in [
            "__Host-zorva_oidc_state=wrong".to_owned(),
            format!("{state_cookie}; {state_cookie}"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!(
                            "/api/v1/auth/oidc/callback?code=abc&state={state_nonce}"
                        ))
                        .header(header::COOKIE, cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let cb = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/auth/oidc/callback?code=abc&state={state_nonce}"
                    ))
                    .header(header::COOKIE, state_cookie)
                    .header(header::ACCEPT, "text/html,application/xhtml+xml")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(cb.status(), StatusCode::SEE_OTHER);
        assert_eq!(cb.headers()[header::LOCATION], "/");
        assert!(cb.headers().contains_key(header::SET_COOKIE));
        assert_eq!(cb.headers().get_all(header::SET_COOKIE).iter().count(), 2);
        let verifier = seen_verifier
            .lock()
            .unwrap()
            .clone()
            .expect("PKCE verifier");
        assert_ne!(verifier, state_nonce);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
        assert_eq!(params.get("code_challenge"), Some(&challenge));
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises multiple provider responses through the router"
    )]
    async fn oidc_rejects_unverified_email_and_userinfo_errors() {
        let key = Arc::new(crate::oidc_verify::test_support::TestEd25519OidcKey::generate("k1"));
        let nonce_cell = Arc::new(std::sync::Mutex::new(String::new()));
        let issuer_cell = Arc::new(std::sync::Mutex::new(String::new()));
        let k_jwks = Arc::clone(&key);
        let k_tok = Arc::clone(&key);
        let n_tok = Arc::clone(&nonce_cell);
        let i_tok = Arc::clone(&issuer_cell);
        let mock = Router::new()
            .route(
                "/jwks",
                get(move || {
                    let k_jwks = Arc::clone(&k_jwks);
                    async move { Json(k_jwks.jwks()) }
                }),
            )
            .route(
                "/token",
                post(move || {
                    let k_tok = Arc::clone(&k_tok);
                    let n_tok = Arc::clone(&n_tok);
                    let i_tok = Arc::clone(&i_tok);
                    async move {
                        let now = Utc::now().timestamp();
                        let id_token = k_tok.sign_jwt(&serde_json::json!({
                            "iss": i_tok.lock().unwrap().clone(),
                            "sub": "sub-owner",
                            "aud": "client",
                            "exp": now + 300,
                            "iat": now,
                            "nonce": n_tok.lock().unwrap().clone(),
                        }));
                        Json(serde_json::json!({"access_token":"test","id_token":id_token}))
                    }
                }),
            )
            .route(
                "/token-redirect",
                post(|| async { axum::response::Redirect::temporary("/token") }),
            )
            .route(
                "/redirect",
                get(|| async { axum::response::Redirect::temporary("/valid") }),
            )
            .route(
                "/valid",
                get(|| async {
                    Json(serde_json::json!({"sub":"sub-owner","email":"owner@example.test","email_verified":true}))
                }),
            )
            .route("/large", get(|| async { "x".repeat(1024 * 1024 + 1) }))
            .route(
                "/false",
                get(|| async {
                    Json(serde_json::json!({"sub":"sub-owner","email":"owner@example.test","email_verified":false}))
                }),
            )
            .route(
                "/missing",
                get(|| async { Json(serde_json::json!({"sub":"sub-owner","email":"owner@example.test"})) }),
            )
            .route(
                "/empty",
                get(|| async { Json(serde_json::json!({"sub":"sub-owner","email":"  ","email_verified":true})) }),
            )
            .route(
                "/error",
                get(|| async {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(
                            serde_json::json!({"sub":"sub-owner","email":"owner@example.test","email_verified":true}),
                        ),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        *issuer_cell.lock().unwrap() = format!("http://{addr}");
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock).await;
        });
        for endpoint in [
            "false",
            "missing",
            "empty",
            "error",
            "redirect",
            "large",
            "token-redirect",
        ] {
            let state = AppState::in_memory_with_oidc(OidcConfig {
                client_id: "client".into(),
                client_secret: "secret".into(),
                auth_url: format!("http://{addr}/auth"),
                token_url: format!(
                    "http://{addr}/{}",
                    if endpoint == "token-redirect" {
                        "token-redirect"
                    } else {
                        "token"
                    }
                ),
                userinfo_url: format!(
                    "http://{addr}/{}",
                    if endpoint == "token-redirect" {
                        "valid"
                    } else {
                        endpoint
                    }
                ),
                redirect_uri: "https://example.test/callback".into(),
                issuer: Some(format!("http://{addr}")),
                jwks_url: Some(format!("http://{addr}/jwks")),
            });
            if endpoint == "false" {
                let DeviceStore::Memory(mem) = &state.store else {
                    panic!("expected memory store")
                };
                let id = uuid::Uuid::new_v4();
                let mut guard = mem.write().await;
                guard.admin_auth.users.insert(
                    id,
                    zorva_core::AdminUser {
                        id,
                        email: "owner@example.test".into(),
                        display_name: "Owner".into(),
                        role: zorva_core::AdminRole::Owner,
                        created_at: Utc::now(),
                    },
                );
                guard
                    .admin_auth
                    .users_by_email
                    .insert("owner@example.test".into(), id);
            }
            let app = build_router(state.clone(), &[]);
            let start = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/auth/oidc/login")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let state_cookie = start.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let body = axum::body::to_bytes(start.into_body(), 16 * 1024)
                .await
                .unwrap();
            let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
            let nonce = payload["state"].as_str().unwrap();
            let auth_url = reqwest::Url::parse(payload["authorize_url"].as_str().unwrap()).unwrap();
            let id_nonce = auth_url
                .query_pairs()
                .find(|(k, _)| k == "nonce")
                .map(|(_, v)| v.into_owned())
                .unwrap();
            *nonce_cell.lock().unwrap() = id_nonce;
            let response = app
                .oneshot(
                    Request::builder()
                        .uri(format!(
                            "/api/v1/auth/oidc/callback?code=test&state={nonce}"
                        ))
                        .header(header::COOKIE, state_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{endpoint}");
            assert!(!response.headers().contains_key(header::SET_COOKIE));
            if let DeviceStore::Memory(mem) = &state.store {
                let guard = mem.read().await;
                assert_eq!(
                    guard.admin_auth.users.len(),
                    usize::from(endpoint == "false")
                );
                assert!(guard.admin_auth.sessions.is_empty());
            } else {
                panic!("expected memory store");
            }
        }
    }

    #[tokio::test]
    async fn oidc_login_rejects_invalid_authorization_url() {
        let state = AppState::in_memory_with_oidc(OidcConfig {
            client_id: "client".into(),
            client_secret: "secret".into(),
            auth_url: "not a URL".into(),
            token_url: "https://example.test/token".into(),
            userinfo_url: "https://example.test/userinfo".into(),
            redirect_uri: "https://example.test/callback".into(),
            issuer: None,
            jwks_url: None,
        });
        let response = build_router(state, &[])
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/oidc/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn oidc_rejects_insecure_or_ambiguous_endpoint_configuration() {
        let valid = OidcConfig {
            client_id: "client".into(),
            client_secret: "secret".into(),
            auth_url: "https://identity.example.test/auth".into(),
            token_url: "https://identity.example.test/token".into(),
            userinfo_url: "https://identity.example.test/userinfo".into(),
            redirect_uri: "https://console.example.test/api/v1/auth/oidc/callback".into(),
            issuer: Some("https://identity.example.test".into()),
            jwks_url: Some("https://identity.example.test/jwks".into()),
        };
        for index in 0..4 {
            let mut config = valid.clone();
            match index {
                0 => config.auth_url = "http://identity.example.test/auth".into(),
                1 => config.token_url = "http://identity.example.test/token".into(),
                2 => config.userinfo_url = "http://identity.example.test/userinfo".into(),
                _ => config.redirect_uri = "http://console.example.test/callback".into(),
            }
            let response = build_router(AppState::in_memory_with_oidc(config), &[])
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/auth/oidc/login")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "endpoint {index}"
            );
        }
        for url in [
            "https://user:password@identity.example.test/auth",
            "https://identity.example.test/auth#fragment",
            "http://localhost/auth",
        ] {
            let mut config = valid.clone();
            config.auth_url = url.into();
            let response = build_router(AppState::in_memory_with_oidc(config), &[])
                .oneshot(
                    Request::builder()
                        .uri("/api/v1/auth/oidc/login")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(
        clippy::too_many_lines,
        reason = "tests OIDC state replay, expiry and migration together"
    )]
    async fn postgres_oidc_state_is_single_use_and_expires() {
        let email = format!("{}@example.test", Uuid::new_v4());
        let sub = format!("sub-{}", Uuid::new_v4());
        let key = Arc::new(crate::oidc_verify::test_support::TestEd25519OidcKey::generate("pg-k1"));
        let nonce_cell = Arc::new(std::sync::Mutex::new(String::new()));
        let issuer_cell = Arc::new(std::sync::Mutex::new(String::new()));
        let k_jwks = Arc::clone(&key);
        let k_tok = Arc::clone(&key);
        let n_tok = Arc::clone(&nonce_cell);
        let i_tok = Arc::clone(&issuer_cell);
        let sub_tok = sub.clone();
        let sub_ui = sub.clone();
        let mock_app = Router::new()
            .route(
                "/jwks",
                get(move || {
                    let k_jwks = Arc::clone(&k_jwks);
                    async move { Json(k_jwks.jwks()) }
                }),
            )
            .route(
                "/token",
                post(move || {
                    let k_tok = Arc::clone(&k_tok);
                    let n_tok = Arc::clone(&n_tok);
                    let i_tok = Arc::clone(&i_tok);
                    let sub_tok = sub_tok.clone();
                    async move {
                        let now = Utc::now().timestamp();
                        let id_token = k_tok.sign_jwt(&serde_json::json!({
                            "iss": i_tok.lock().unwrap().clone(),
                            "sub": sub_tok,
                            "aud": "test",
                            "exp": now + 300,
                            "iat": now,
                            "nonce": n_tok.lock().unwrap().clone(),
                        }));
                        Json(serde_json::json!({"access_token":"test","id_token":id_token}))
                    }
                }),
            )
            .route(
                "/userinfo",
                get(move || {
                    let email = email.clone();
                    let sub_ui = sub_ui.clone();
                    async move {
                        Json(serde_json::json!({"sub":sub_ui,"email":email,"email_verified":true,"name":"Test"}))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        *issuer_cell.lock().unwrap() = format!("http://{addr}");
        let mock_task = tokio::spawn(async move { axum::serve(listener, mock_app).await.unwrap() });
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let mut state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let _ = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        state.oidc = Some(OidcConfig {
            client_id: "test".into(),
            client_secret: "test".into(),
            auth_url: format!("http://{addr}/auth"),
            token_url: format!("http://{addr}/token"),
            userinfo_url: format!("http://{addr}/userinfo"),
            redirect_uri: "https://example.test/callback".into(),
            issuer: Some(format!("http://{addr}")),
            jwks_url: Some(format!("http://{addr}/jwks")),
        });
        let app = build_router(state.clone(), &[]);
        let start = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/oidc/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::OK);
        let body = axum::body::to_bytes(start.into_body(), 16 * 1024)
            .await
            .unwrap();
        let data: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let nonce = data["state"].as_str().unwrap();
        let auth_url = reqwest::Url::parse(data["authorize_url"].as_str().unwrap()).unwrap();
        *nonce_cell.lock().unwrap() = auth_url
            .query_pairs()
            .find(|(k, _)| k == "nonce")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let callback = |nonce: &str| {
            Request::builder()
                .uri(format!(
                    "/api/v1/auth/oidc/callback?code=test&state={nonce}"
                ))
                .header(header::COOKIE, format!("__Host-zorva_oidc_state={nonce}"))
                .body(Body::empty())
                .unwrap()
        };
        assert_eq!(
            app.clone()
                .oneshot(callback("unknown"))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.clone().oneshot(callback(nonce)).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            app.clone().oneshot(callback(nonce)).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let start = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/oidc/login")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = axum::body::to_bytes(start.into_body(), 16 * 1024)
            .await
            .unwrap();
        let data: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let expired = data["state"].as_str().unwrap();
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL store required")
        };
        sqlx::query("UPDATE admin_oidc_states SET expires_at = now() - interval '1 second' WHERE state_hash = $1")
            .bind(hash_token_hex(expired)).execute(pool).await.unwrap();
        let legacy = "pre-pkce-state";
        sqlx::query("INSERT INTO admin_oidc_states (state_hash, expires_at) VALUES ($1, now() + interval '5 minutes')")
            .bind(hash_token_hex(legacy)).execute(pool).await.unwrap();
        assert_eq!(
            app.clone()
                .oneshot(callback(legacy))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            app.oneshot(callback(expired)).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        mock_task.abort();
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(
        clippy::too_many_lines,
        reason = "tests registration and replay protection through HTTP"
    )]
    async fn postgres_passkey_challenges_and_counters_are_single_use() {
        async fn login(
            app: &Router,
            key: &zorva_core::DeviceIdentityKey,
            credential: &str,
            count: u32,
        ) -> StatusCode {
            let start = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/auth/passkey/login/start")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(start.status(), StatusCode::OK);
            let challenge: zorva_core::PasskeyChallengeResponse = serde_json::from_slice(
                &axum::body::to_bytes(start.into_body(), 16 * 1024)
                    .await
                    .unwrap(),
            )
            .unwrap();
            let assertion = zorva_core::PasskeyAssertionRequest {
                challenge_id: challenge.challenge_id,
                credential_id: credential.into(),
                signature_b64: key.sign_b64(challenge.challenge_b64.as_bytes()),
                sign_count: count,
            };
            let request = || {
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/passkey/login/finish")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&assertion).unwrap()))
                    .unwrap()
            };
            let first = app.clone().oneshot(request()).await.unwrap();
            assert_eq!(
                app.clone().oneshot(request()).await.unwrap().status(),
                StatusCode::UNAUTHORIZED
            );
            first.status()
        }
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let app = build_router(state, &[]);
        let key = zorva_core::DeviceIdentityKey::generate(false).unwrap();
        let credential_id = format!("cred-{}", Uuid::new_v4());
        let start = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/passkey/register/start")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start.status(), StatusCode::OK);
        let challenge: zorva_core::PasskeyChallengeResponse = serde_json::from_slice(
            &axum::body::to_bytes(start.into_body(), 16 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let finish = zorva_core::PasskeyRegisterFinishRequest {
            challenge_id: challenge.challenge_id,
            credential_id: credential_id.clone(),
            public_key_b64: key.public_key_b64(),
            label: "test".into(),
            signature_b64: key.sign_b64(challenge.challenge_b64.as_bytes()),
        };
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/passkey/register/finish")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&finish).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert_eq!(login(&app, &key, &credential_id, 1).await, StatusCode::OK);
        assert_eq!(
            login(&app, &key, &credential_id, 1).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(login(&app, &key, &credential_id, 0).await, StatusCode::OK);
        assert_eq!(
            login(&app, &key, &credential_id, 1).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(login(&app, &key, &credential_id, 2).await, StatusCode::OK);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Tests bootstrap, invalid signature rejection, and valid Ed25519 passkey login"
    )]
    async fn passkey_login_verifies_ed25519_signature_and_rejects_bad_signature() {
        let state = AppState::default();
        let token = ensure_bootstrap_token(&state)
            .await
            .expect("bootstrap")
            .expect("token");
        let app = build_router(state, &[]);
        let key = zorva_core::DeviceIdentityKey::generate(false).expect("key");

        let boot_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/bootstrap")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&zorva_core::BootstrapCompleteRequest {
                            token,
                            email: "passkey-owner@example.com".to_owned(),
                            display_name: "Passkey Owner".to_owned(),
                            credential_id: "cred-passkey-1".to_owned(),
                            public_key_b64: key.public_key_b64(),
                            label: Some("Laptop".to_owned()),
                        })
                        .expect("json"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(boot_resp.status(), StatusCode::CREATED);

        let start_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/passkey/login/start")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(start_resp.status(), StatusCode::OK);
        let challenge: zorva_core::PasskeyChallengeResponse = serde_json::from_slice(
            &axum::body::to_bytes(start_resp.into_body(), 16 * 1024)
                .await
                .expect("body"),
        )
        .expect("challenge");

        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/passkey/login/finish")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&zorva_core::PasskeyAssertionRequest {
                            challenge_id: challenge.challenge_id.clone(),
                            credential_id: "cred-passkey-1".to_owned(),
                            signature_b64: zorva_core::generate_random_b64(64),
                            sign_count: 1,
                        })
                        .expect("json"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

        // Challenges are single-use on failure/consumption; request a fresh challenge for valid login.
        let retry_start_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/passkey/login/start")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(retry_start_resp.status(), StatusCode::OK);
        let retry_challenge: zorva_core::PasskeyChallengeResponse = serde_json::from_slice(
            &axum::body::to_bytes(retry_start_resp.into_body(), 16 * 1024)
                .await
                .expect("body"),
        )
        .expect("retry challenge");

        let signature_b64 = key.sign_b64(retry_challenge.challenge_b64.as_bytes());
        let ok_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/auth/passkey/login/finish")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&zorva_core::PasskeyAssertionRequest {
                            challenge_id: retry_challenge.challenge_id,
                            credential_id: "cred-passkey-1".to_owned(),
                            signature_b64,
                            sign_count: 1,
                        })
                        .expect("json"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(ok_resp.status(), StatusCode::OK);
        assert!(ok_resp.headers().contains_key(header::SET_COOKIE));
    }

    #[tokio::test]
    async fn sync_persists_check_results_and_only_appends_history_on_status_change() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;
        let device_id = DeviceId::new();
        let check_id = zorva_core::CheckId::parse("disk.luks_enabled").expect("id");

        let peer = enroll_test_peer(&app, device_id, "fedora45-checks-01").await;
        for status in [
            zorva_core::CheckStatus::Fail,
            zorva_core::CheckStatus::Fail,
            zorva_core::CheckStatus::Pass,
        ] {
            let mut sync_req = build_test_sync_req(device_id, "fedora45-checks-01");
            sync_req.status.check_results = vec![zorva_core::CheckResult {
                check_id: check_id.clone(),
                status,
                mode: zorva_core::CheckMode::Report,
                enforcement: zorva_core::EnforcementOutcome::NotAttempted,
                summary: format!("status={status:?}"),
                details: None,
                remediation_hint: None,
                evaluated_at: Utc::now(),
                duration_ms: 1,
            }];
            assign_test_result_policy(&state, &mut sync_req).await;
            let resp = test_sync(&app, peer.clone(), &sync_req).await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        let dev_checks = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{device_id}/checks"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(dev_checks.status(), StatusCode::OK);
        let dev_val: zorva_core::DeviceChecksResponse = serde_json::from_slice(
            &axum::body::to_bytes(dev_checks.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        assert_eq!(dev_val.state, zorva_core::DeviceState::Compliant);
        assert_eq!(dev_val.score, 100);

        let hist_resp = app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/devices/{device_id}/checks/{check_id}/history"
                    ))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(hist_resp.status(), StatusCode::OK);
        let history: Vec<zorva_core::CheckHistoryEntry> = serde_json::from_slice(
            &axum::body::to_bytes(hist_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("history");
        // 3 syncs with Fail -> Fail -> Pass should produce only 2 history transitions.
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].new_status, zorva_core::CheckStatus::Fail);
        assert_eq!(history[1].new_status, zorva_core::CheckStatus::Pass);
    }

    #[tokio::test]
    async fn fleet_compliance_returns_state_counts_and_top_five_failing_checks() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, _) = create_test_admin_session(&state, zorva_core::AdminRole::Viewer).await;

        let checks: Vec<zorva_core::CheckId> = (1..=6)
            .map(|i| zorva_core::CheckId::parse(&format!("area.rule_{i}")).expect("id"))
            .collect();

        for d_idx in 0..2 {
            let device_id = DeviceId::new();
            let mut sync_req = build_test_sync_req(device_id, &format!("host-{d_idx}"));
            sync_req.status.check_results = checks
                .iter()
                .enumerate()
                .map(|(c_idx, cid)| zorva_core::CheckResult {
                    check_id: cid.clone(),
                    status: if d_idx == 0 || c_idx < 5 {
                        zorva_core::CheckStatus::Fail
                    } else {
                        zorva_core::CheckStatus::Pass
                    },
                    mode: zorva_core::CheckMode::Report,
                    enforcement: zorva_core::EnforcementOutcome::NotAttempted,
                    summary: "check".to_owned(),
                    details: None,
                    remediation_hint: None,
                    evaluated_at: Utc::now(),
                    duration_ms: 1,
                })
                .collect();
            let peer = enroll_test_peer(&app, device_id, &sync_req.hostname).await;
            assign_test_result_policy(&state, &mut sync_req).await;
            let resp = test_sync(&app, peer, &sync_req).await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        let fleet_resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/v1/fleet/compliance")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(fleet_resp.status(), StatusCode::OK);
        let report: zorva_core::FleetComplianceReport = serde_json::from_slice(
            &axum::body::to_bytes(fleet_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("report");
        assert_eq!(report.total_devices, 2);
        assert_eq!(report.counts_by_state.at_risk, 2);
        assert_eq!(report.top_failing_checks.len(), 5);
        assert_eq!(report.top_failing_checks[0].failing_devices, 2);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Tests catalog param validation (422), pack assignment, and signed bundle resolution"
    )]
    async fn assign_pack_validates_params_resolves_checks_and_writes_audit() {
        let state = AppState::default();
        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            let cid = zorva_core::CheckId::parse("updates.security_pending").expect("id");
            guard.checks.catalog.insert(
                cid.clone(),
                zorva_core::CheckDefinition {
                    id: cid,
                    title: "Pending security updates".to_owned(),
                    description: "Checks security updates".to_owned(),
                    area: "updates".to_owned(),
                    severity: zorva_core::Severity::High,
                    default_mode: zorva_core::CheckMode::Report,
                    remediation_kind: zorva_core::RemediationKind::Automatic,
                    remediation_hint: "Run dnf5 upgrade".to_owned(),
                    requires_confirmation: false,
                    reboot_required: false,
                    params: vec![zorva_core::ParamSpec {
                        name: "max_age_days".to_owned(),
                        description: "Max days".to_owned(),
                        kind: zorva_core::ParamType::Int,
                        default: zorva_core::ParamValue::Int(7),
                        min: Some(0),
                        max: Some(90),
                        allowed_values: Vec::new(),
                    }],
                    references: Vec::new(),
                },
            );
            for pack in zorva_core::builtin_check_packs() {
                for entry in pack.pack.entries {
                    if guard.checks.catalog.contains_key(&entry.check_id) {
                        continue;
                    }
                    let id = entry.check_id;
                    guard.checks.catalog.insert(
                        id.clone(),
                        zorva_core::CheckDefinition {
                            title: id.as_str().to_owned(),
                            description: id.as_str().to_owned(),
                            area: id.area().to_owned(),
                            id,
                            severity: zorva_core::Severity::Medium,
                            default_mode: zorva_core::CheckMode::Report,
                            remediation_kind: zorva_core::RemediationKind::Manual,
                            remediation_hint: "fix".to_owned(),
                            requires_confirmation: false,
                            reboot_required: false,
                            params: entry
                                .params
                                .iter()
                                .map(|(k, v)| zorva_core::ParamSpec {
                                    name: k.clone(),
                                    description: k.clone(),
                                    kind: v.kind(),
                                    default: v.clone(),
                                    min: None,
                                    max: None,
                                    allowed_values: Vec::new(),
                                })
                                .collect(),
                            references: Vec::new(),
                        },
                    );
                }
            }
        }
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) = create_test_admin_session(&state, zorva_core::AdminRole::Owner).await;
        let device_id = DeviceId::new();
        let peer = register_test_device(&app, device_id, "pack-host-01").await;

        let bad_assign = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/v1/devices/{device_id}/assignment"))
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::to_vec(&zorva_core::DeviceAssignmentRequest {
                            pack_id: "recommended".to_owned(),
                            overrides: vec![zorva_core::CheckOverride {
                                check_id: zorva_core::CheckId::parse("updates.security_pending")
                                    .expect("id"),
                                mode: Some(zorva_core::CheckMode::Enforce),
                                severity: None,
                                params: BTreeMap::from([(
                                    "max_age_days".to_owned(),
                                    zorva_core::ParamValue::Int(999),
                                )]),
                            }],
                            maintenance_window_utc: None,
                        })
                        .expect("json"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(bad_assign.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let ok_assign = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/v1/devices/{device_id}/assignment"))
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(
                        serde_json::to_vec(&zorva_core::DeviceAssignmentRequest {
                            pack_id: "recommended".to_owned(),
                            overrides: vec![zorva_core::CheckOverride {
                                check_id: zorva_core::CheckId::parse("flatpak.remotes_allowed")
                                    .expect("id"),
                                mode: Some(zorva_core::CheckMode::Enforce),
                                severity: None,
                                params: BTreeMap::new(),
                            }],
                            maintenance_window_utc: Some("02:00-04:00".to_owned()),
                        })
                        .expect("json"),
                    ))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(ok_assign.status(), StatusCode::OK);

        let sync_req = build_test_sync_req(device_id, "pack-host-01");
        let sync_resp = test_sync(&app, peer, &sync_req).await;
        assert_eq!(sync_resp.status(), StatusCode::OK);
        let parsed_sync: SyncResponse = serde_json::from_slice(
            &axum::body::to_bytes(sync_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("sync");
        assert!(parsed_sync.signed_bundle.is_some());
        assert!(parsed_sync.spec.checks.iter().any(|c| {
            c.check_id.as_str() == "flatpak.remotes_allowed"
                && c.mode == zorva_core::CheckMode::Enforce
        }));
    }
}
