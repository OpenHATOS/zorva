//! Multi-tenant data isolation and authorization context (RFC-0008-R1 through R8, R11, R12).
//!
//! Single-organization self-hosted deployments operate seamlessly inside [`DEFAULT_TENANT_ID`]
//! without requiring multi-tenant configuration. When multiple tenants exist, every administrator
//! session, device identity, store query, and background worker is strictly scoped to its tenant.

use crate::deep_scan::store::{Record, tenant_of};
use crate::{ApiError, AppState, DeviceStore, admin_auth, parse_device_id};
use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::HashMap;
use uuid::Uuid;
use zorva_core::{AdminRole, AdminSessionInfo, DeviceId};

/// Canonical UUID of the seeded `default` organization tenant (RFC-0008-R8).
pub const DEFAULT_TENANT_ID: Uuid = Uuid::from_u128(1);
/// Canonical slug of the seeded `default` organization tenant.
pub const DEFAULT_TENANT_SLUG: &str = "default";
/// Canonical display name of the seeded `default` organization tenant.
pub const DEFAULT_TENANT_NAME: &str = "Default Organization";
/// Optional request header allowing an operator with multiple memberships to scope one request.
pub const TENANT_HEADER_NAME: &str = "x-zorva-tenant-id";

/// Per-request authorized tenant context injected by `require_admin_session`.
///
/// Never stored on pooled database connections or global state (RFC-0008-R12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantContext {
    /// Authorized tenant UUID for this request.
    pub tenant_id: Uuid,
    /// Authorized tenant slug.
    pub slug: String,
    /// Operator's role within this tenant.
    pub role: AdminRole,
}

impl Default for TenantContext {
    fn default() -> Self {
        Self {
            tenant_id: DEFAULT_TENANT_ID,
            slug: DEFAULT_TENANT_SLUG.to_owned(),
            role: AdminRole::Owner,
        }
    }
}

/// Stored tenant organization metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantRecord {
    /// Unique tenant UUID.
    pub id: Uuid,
    /// URL-safe unique tenant slug.
    pub slug: String,
    /// Human-readable organization display name.
    pub display_name: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Summary of one tenant membership returned by `GET /api/v1/tenants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantMembershipSummary {
    /// Tenant UUID.
    pub id: Uuid,
    /// Tenant slug.
    pub slug: String,
    /// Tenant display name.
    pub display_name: String,
    /// Operator role in this tenant.
    pub role: AdminRole,
}

/// Response returned by `GET /api/v1/tenants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantListResponse {
    /// Currently active tenant UUID for the session.
    pub active_tenant_id: Uuid,
    /// Tenants this operator belongs to.
    pub tenants: Vec<TenantMembershipSummary>,
}

/// Request body for `POST /api/v1/tenants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTenantRequest {
    /// Unique URL-safe slug (`[a-z0-9-]`, 2..=63 chars).
    pub slug: String,
    /// Human-readable display name.
    pub display_name: String,
}

/// Request body for `POST /api/v1/tenants/select`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectTenantRequest {
    /// Target tenant UUID to bind to the active administrator session.
    pub tenant_id: Uuid,
}

/// Request body for `POST /api/v1/tenants/{id}/members`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpsertTenantMemberRequest {
    /// Administrator user UUID.
    pub user_id: Uuid,
    /// Role granted within the tenant.
    pub role: AdminRole,
}

/// In-memory tenant ownership tables mirroring PostgreSQL `0040_tenants_and_isolation.sql`.
#[derive(Debug)]
pub(crate) struct MemoryTenancyState {
    pub tenants: HashMap<Uuid, TenantRecord>,
    pub memberships: HashMap<(Uuid, Uuid), AdminRole>,
    pub device_tenants: HashMap<DeviceId, Uuid>,
    pub group_tenants: HashMap<String, Uuid>,
    pub pack_tenants: HashMap<String, Uuid>,
    pub rollout_tenants: HashMap<String, Uuid>,
    pub exception_tenants: HashMap<String, Uuid>,
    pub alert_channel_tenants: HashMap<String, Uuid>,
    pub alert_delivery_tenants: HashMap<String, Uuid>,
    pub enrollment_code_tenants: HashMap<String, Uuid>,
    pub mesh_resource_tenants: HashMap<String, Uuid>,
    pub mesh_grant_tenants: HashMap<String, Uuid>,
    pub audit_sink_tenants: HashMap<String, Uuid>,
    pub fleet_audit_tenants: HashMap<String, Uuid>,
    pub admin_audit_tenants: HashMap<String, Uuid>,
    pub webhook_delivery_tenants: HashMap<Uuid, Uuid>,
}

impl Default for MemoryTenancyState {
    fn default() -> Self {
        let mut tenants = HashMap::new();
        tenants.insert(
            DEFAULT_TENANT_ID,
            TenantRecord {
                id: DEFAULT_TENANT_ID,
                slug: DEFAULT_TENANT_SLUG.to_owned(),
                display_name: DEFAULT_TENANT_NAME.to_owned(),
                created_at: Utc::now(),
            },
        );
        Self {
            tenants,
            memberships: HashMap::new(),
            device_tenants: HashMap::new(),
            group_tenants: HashMap::new(),
            pack_tenants: HashMap::new(),
            rollout_tenants: HashMap::new(),
            exception_tenants: HashMap::new(),
            alert_channel_tenants: HashMap::new(),
            alert_delivery_tenants: HashMap::new(),
            enrollment_code_tenants: HashMap::new(),
            mesh_resource_tenants: HashMap::new(),
            mesh_grant_tenants: HashMap::new(),
            audit_sink_tenants: HashMap::new(),
            fleet_audit_tenants: HashMap::new(),
            admin_audit_tenants: HashMap::new(),
            webhook_delivery_tenants: HashMap::new(),
        }
    }
}

impl MemoryTenancyState {
    #[must_use]
    pub(crate) fn device_tenant(&self, device_id: DeviceId) -> Uuid {
        self.device_tenants
            .get(&device_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn group_tenant(&self, group_id: &str) -> Uuid {
        self.group_tenants
            .get(group_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn pack_tenant(&self, pack_id: &str) -> Uuid {
        self.pack_tenants
            .get(pack_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn rollout_tenant(&self, rollout_id: &str) -> Uuid {
        self.rollout_tenants
            .get(rollout_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn exception_tenant(&self, exception_id: &str) -> Uuid {
        self.exception_tenants
            .get(exception_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn alert_channel_tenant(&self, channel_id: &str) -> Uuid {
        self.alert_channel_tenants
            .get(channel_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn alert_delivery_tenant(&self, delivery_id: &str) -> Uuid {
        self.alert_delivery_tenants
            .get(delivery_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn enrollment_code_tenant(&self, code_id: &str) -> Uuid {
        self.enrollment_code_tenants
            .get(code_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn mesh_resource_tenant(&self, resource_id: &str) -> Uuid {
        self.mesh_resource_tenants
            .get(resource_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn mesh_grant_tenant(&self, grant_id: &str) -> Uuid {
        self.mesh_grant_tenants
            .get(grant_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn audit_sink_tenant(&self, sink_id: &str) -> Uuid {
        self.audit_sink_tenants
            .get(sink_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn fleet_audit_tenant(&self, event_id: &str) -> Uuid {
        self.fleet_audit_tenants
            .get(event_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn admin_audit_tenant(&self, event_id: &str) -> Uuid {
        self.admin_audit_tenants
            .get(event_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }

    #[must_use]
    pub(crate) fn webhook_delivery_tenant(&self, delivery_id: Uuid) -> Uuid {
        self.webhook_delivery_tenants
            .get(&delivery_id)
            .copied()
            .unwrap_or(DEFAULT_TENANT_ID)
    }
}

/// Resolves the authorized [`TenantContext`] for an authenticated administrator request.
///
/// Fails closed with RFC 9457 `403 Forbidden` if the tenant does not exist or the user lacks
/// membership in the selected tenant (RFC-0008-R1, R11).
pub(crate) async fn resolve_operator_tenant_context(
    store: &DeviceStore,
    user: &zorva_core::AdminUser,
    session_tenant_id: Uuid,
    headers: &HeaderMap,
) -> Result<TenantContext, ApiError> {
    let requested_tenant = match headers.get(TENANT_HEADER_NAME) {
        Some(raw) => {
            let text = raw
                .to_str()
                .map_err(|_| ApiError::BadRequest("invalid X-Zorva-Tenant-Id header".to_owned()))?
                .trim();
            Uuid::parse_str(text)
                .map_err(|_| ApiError::BadRequest("invalid X-Zorva-Tenant-Id UUID".to_owned()))?
        }
        None => session_tenant_id,
    };

    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let tenant = guard
                .tenancy
                .tenants
                .get(&requested_tenant)
                .ok_or_else(|| {
                    ApiError::Forbidden("tenant context cannot be established".to_owned())
                })?;
            let role = guard
                .tenancy
                .memberships
                .get(&(requested_tenant, user.id))
                .copied()
                .or_else(|| {
                    // Single-tenant backward compatibility: accounts inserted into the default
                    // tenant without an explicit membership entry keep their default-tenant role
                    // unless they explicitly have memberships exclusively in other tenants.
                    let has_any_membership = guard
                        .tenancy
                        .memberships
                        .keys()
                        .any(|(_, uid)| *uid == user.id);
                    if requested_tenant == DEFAULT_TENANT_ID && !has_any_membership {
                        Some(user.role)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    ApiError::Forbidden(
                        "operator is not a member of the requested tenant".to_owned(),
                    )
                })?;
            Ok(TenantContext {
                tenant_id: tenant.id,
                slug: tenant.slug.clone(),
                role,
            })
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT t.id, t.slug, m.role
                 FROM tenants t
                 JOIN tenant_memberships m ON m.tenant_id = t.id
                 WHERE t.id = $1 AND m.user_id = $2",
            )
            .bind(requested_tenant)
            .bind(user.id)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            if let Some(row) = row {
                let role_str: String = row.try_get("role").map_err(|_| ApiError::Internal)?;
                let role = AdminRole::from_str_name(&role_str).ok_or_else(|| {
                    ApiError::Forbidden("unrecognized tenant membership role".to_owned())
                })?;
                return Ok(TenantContext {
                    tenant_id: row.try_get("id").map_err(|_| ApiError::Internal)?,
                    slug: row.try_get("slug").map_err(|_| ApiError::Internal)?,
                    role,
                });
            }
            // If an existing user row has zero memberships yet (e.g. legacy test insert),
            // preserve default-tenant membership only for DEFAULT_TENANT_ID.
            if requested_tenant == DEFAULT_TENANT_ID {
                let has_any: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM tenant_memberships WHERE user_id = $1)",
                )
                .bind(user.id)
                .fetch_one(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
                if !has_any {
                    return Ok(TenantContext {
                        tenant_id: DEFAULT_TENANT_ID,
                        slug: DEFAULT_TENANT_SLUG.to_owned(),
                        role: user.role,
                    });
                }
            }
            Err(ApiError::Forbidden(
                "operator is not a member of the requested tenant".to_owned(),
            ))
        }
    }
}

/// Resolves the authoritative `tenant_id` of an enrolled device from storage (RFC-0008-R4).
pub(crate) async fn resolve_device_tenant(
    store: &DeviceStore,
    device_id: DeviceId,
) -> Result<Option<Uuid>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.devices.contains_key(&device_id) {
                return Ok(None);
            }
            Ok(Some(guard.tenancy.device_tenant(device_id)))
        }
        DeviceStore::Postgres(pool) => {
            let tenant: Option<Uuid> =
                sqlx::query_scalar("SELECT tenant_id FROM devices WHERE id = $1")
                    .bind(device_id.as_uuid())
                    .fetch_optional(pool)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            Ok(tenant)
        }
    }
}

/// Percent-decodes a single URI path segment using the same UTF-8 rules as Axum `Path`,
/// rejecting malformed percent sequences so encoded IDs cannot bypass tenant boundary checks.
fn decode_uri_segment(raw: &str) -> Result<String, ApiError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ApiError::BadRequest(
                    "malformed percent-encoding in request path".to_owned(),
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| {
                ApiError::BadRequest("malformed percent-encoding in request path".to_owned())
            })?;
            let decoded = u8::from_str_radix(hex, 16).map_err(|_| {
                ApiError::BadRequest("malformed percent-encoding in request path".to_owned())
            })?;
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        ApiError::BadRequest("non-UTF-8 percent-encoded segment in request path".to_owned())
    })
}

/// Middleware defense-in-depth gate: enforces that any path-targeted admin resource belongs to
/// `tenant.tenant_id`, returning RFC 9457 `403 Forbidden` for cross-tenant references (RFC-0008-R3).
pub(crate) async fn enforce_path_tenant_boundary(
    store: &DeviceStore,
    tenant_id: Uuid,
    method: &Method,
    path: &str,
) -> Result<(), ApiError> {
    let raw_segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    // All admin API routes start with /api/v1/...
    if raw_segments.len() < 4 || raw_segments[0] != "api" || raw_segments[1] != "v1" {
        return Ok(());
    }
    let seg2 = decode_uri_segment(raw_segments[2])?;
    let seg3 = raw_segments
        .get(3)
        .map(|s| decode_uri_segment(s))
        .transpose()?;
    let seg4 = raw_segments
        .get(4)
        .map(|s| decode_uri_segment(s))
        .transpose()?;
    match (seg2.as_str(), seg3.as_deref(), seg4.as_deref()) {
        ("devices", Some(raw_id), _) | ("mesh", Some("nodes"), Some(raw_id)) => {
            if let Ok(device_id) = parse_device_id(raw_id)
                && let Some(owner) = resolve_device_tenant(store, device_id).await?
                && owner != tenant_id
            {
                return Err(cross_tenant_forbidden());
            }
        }
        ("groups", Some(group_id), _) => {
            if let Some(owner) = resolve_group_tenant(store, group_id).await?
                && owner != tenant_id
            {
                return Err(cross_tenant_forbidden());
            }
        }
        ("rollouts", Some(rollout_id), _) => {
            if let Some(owner) = resolve_rollout_tenant(store, rollout_id).await?
                && owner != tenant_id
            {
                return Err(cross_tenant_forbidden());
            }
        }
        ("exceptions", Some(exception_id), _) if exception_id != "expiring" => {
            if let Some(owner) = resolve_exception_tenant(store, exception_id).await?
                && owner != tenant_id
            {
                return Err(cross_tenant_forbidden());
            }
        }
        ("alerts", Some("channels"), Some(channel_id)) => {
            if let Some(owner) = resolve_alert_channel_tenant(store, channel_id).await?
                && owner != tenant_id
            {
                return Err(cross_tenant_forbidden());
            }
        }
        ("enrollment-codes", Some(code_id), _) => {
            if let Some(owner) = resolve_enrollment_code_tenant(store, code_id).await?
                && owner != tenant_id
            {
                return Err(cross_tenant_forbidden());
            }
        }
        ("mesh", Some("resources"), Some(resource_id)) => {
            if let Some(owner) = resolve_mesh_resource_tenant(store, resource_id).await?
                && owner != tenant_id
            {
                return Err(cross_tenant_forbidden());
            }
        }
        ("mesh", Some("grants"), Some(grant_id)) => {
            if let Some(owner) = resolve_mesh_grant_tenant(store, grant_id).await?
                && owner != tenant_id
            {
                return Err(cross_tenant_forbidden());
            }
        }
        ("packs", Some(pack_id), _) => {
            if let Some((owner, builtin)) = resolve_pack_tenant(store, pack_id).await? {
                let is_write = !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
                if (is_write || !builtin) && owner != tenant_id {
                    return Err(cross_tenant_forbidden());
                }
            }
        }
        ("admin", Some("deep-scan"), Some(kind)) => {
            if let Some(owner) = deep_scan_record_tenant(store, kind, raw_segments.get(5)).await?
                && owner != tenant_id
            {
                return Err(cross_tenant_forbidden());
            }
        }
        ("protection", Some("webhook-dead-letters"), Some(raw_delivery)) => {
            if let Ok(delivery_id) = Uuid::parse_str(raw_delivery)
                && let Some(owner) = resolve_webhook_delivery_tenant(store, delivery_id).await?
                && owner != tenant_id
            {
                return Err(cross_tenant_forbidden());
            }
        }
        _ => {}
    }
    Ok(())
}

/// Returns the tenant of the job or the submission in a deep scan path.
///
/// Paths with a hash are different. They give `404`, because `403` would tell that another tenant
/// has the file (RFC-0010-R37).
async fn deep_scan_record_tenant(
    store: &DeviceStore,
    kind: &str,
    raw_id: Option<&&str>,
) -> Result<Option<Uuid>, ApiError> {
    let record = match kind {
        "jobs" => Record::Job,
        "submissions" => Record::Submission,
        _ => return Ok(None),
    };
    let Some(raw_id) = raw_id else {
        return Ok(None);
    };
    match Uuid::parse_str(&decode_uri_segment(raw_id)?) {
        Ok(id) => tenant_of(store, record(id)).await,
        // The route refuses the ID.
        Err(_) => Ok(None),
    }
}

/// Returns a standard RFC 9457 `403 Forbidden` error for cross-tenant access attempts (RFC-0008-R3).
#[must_use]
pub(crate) fn cross_tenant_forbidden() -> ApiError {
    ApiError::Forbidden("resource belongs to a different tenant".to_owned())
}

pub(crate) async fn resolve_group_tenant(
    store: &DeviceStore,
    group_id: &str,
) -> Result<Option<Uuid>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.fleet.groups.contains_key(group_id) {
                return Ok(None);
            }
            Ok(Some(guard.tenancy.group_tenant(group_id)))
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar("SELECT tenant_id FROM device_groups WHERE group_id = $1")
                .bind(group_id)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)
        }
    }
}

pub(crate) async fn resolve_rollout_tenant(
    store: &DeviceStore,
    rollout_id: &str,
) -> Result<Option<Uuid>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.fleet.rollouts.contains_key(rollout_id) {
                return Ok(None);
            }
            Ok(Some(guard.tenancy.rollout_tenant(rollout_id)))
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar("SELECT tenant_id FROM rollout_rings WHERE rollout_id = $1")
                .bind(rollout_id)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)
        }
    }
}

pub(crate) async fn resolve_exception_tenant(
    store: &DeviceStore,
    exception_id: &str,
) -> Result<Option<Uuid>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.exceptions.exceptions.contains_key(exception_id) {
                return Ok(None);
            }
            Ok(Some(guard.tenancy.exception_tenant(exception_id)))
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar("SELECT tenant_id FROM check_exceptions WHERE exception_id = $1")
                .bind(exception_id)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)
        }
    }
}

pub(crate) async fn resolve_alert_channel_tenant(
    store: &DeviceStore,
    channel_id: &str,
) -> Result<Option<Uuid>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.alerts.channels.contains_key(channel_id) {
                return Ok(None);
            }
            Ok(Some(guard.tenancy.alert_channel_tenant(channel_id)))
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar("SELECT tenant_id FROM alert_channels WHERE channel_id = $1")
                .bind(channel_id)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)
        }
    }
}

pub(crate) async fn resolve_enrollment_code_tenant(
    store: &DeviceStore,
    code_id: &str,
) -> Result<Option<Uuid>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.enrollment.codes.contains_key(code_id) {
                return Ok(None);
            }
            Ok(Some(guard.tenancy.enrollment_code_tenant(code_id)))
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar("SELECT tenant_id FROM enrollment_codes WHERE code_id = $1")
                .bind(code_id)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)
        }
    }
}

pub(crate) async fn resolve_mesh_resource_tenant(
    store: &DeviceStore,
    resource_id: &str,
) -> Result<Option<Uuid>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.mesh.resources.contains_key(resource_id) {
                return Ok(None);
            }
            Ok(Some(guard.tenancy.mesh_resource_tenant(resource_id)))
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar("SELECT tenant_id FROM private_resources WHERE resource_id = $1")
                .bind(resource_id)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)
        }
    }
}

pub(crate) async fn resolve_mesh_grant_tenant(
    store: &DeviceStore,
    grant_id: &str,
) -> Result<Option<Uuid>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.mesh.grants.contains_key(grant_id) {
                return Ok(None);
            }
            Ok(Some(guard.tenancy.mesh_grant_tenant(grant_id)))
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar("SELECT tenant_id FROM access_grants WHERE grant_id = $1")
                .bind(grant_id)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)
        }
    }
}

pub(crate) async fn resolve_pack_tenant(
    store: &DeviceStore,
    pack_id: &str,
) -> Result<Option<(Uuid, bool)>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let Some(stored) = guard.packs.packs.get(pack_id) else {
                return Ok(None);
            };
            Ok(Some((guard.tenancy.pack_tenant(pack_id), stored.builtin)))
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query("SELECT tenant_id, builtin FROM check_packs WHERE id = $1")
                .bind(pack_id)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            match row {
                Some(row) => Ok(Some((
                    row.try_get("tenant_id").map_err(|_| ApiError::Internal)?,
                    row.try_get("builtin").map_err(|_| ApiError::Internal)?,
                ))),
                None => Ok(None),
            }
        }
    }
}

pub(crate) async fn resolve_webhook_delivery_tenant(
    store: &DeviceStore,
    delivery_id: Uuid,
) -> Result<Option<Uuid>, ApiError> {
    match store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            if !guard.webhook_outbox.contains_key(&delivery_id) {
                return Ok(None);
            }
            Ok(Some(guard.tenancy.webhook_delivery_tenant(delivery_id)))
        }
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar("SELECT tenant_id FROM webhook_outbox WHERE id = $1")
                .bind(delivery_id)
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)
        }
    }
}

/// Lists tenants the authenticated administrator belongs to, plus the active session tenant.
pub(crate) async fn list_operator_tenants(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<TenantListResponse>, ApiError> {
    let tenants = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let mut items: Vec<TenantMembershipSummary> = guard
                .tenancy
                .memberships
                .iter()
                .filter(|((_, uid), _)| *uid == session.user.id)
                .filter_map(|((tid, _), role)| {
                    guard
                        .tenancy
                        .tenants
                        .get(tid)
                        .map(|t| TenantMembershipSummary {
                            id: t.id,
                            slug: t.slug.clone(),
                            display_name: t.display_name.clone(),
                            role: *role,
                        })
                })
                .collect();
            if items.is_empty()
                && let Some(default_t) = guard.tenancy.tenants.get(&DEFAULT_TENANT_ID)
            {
                items.push(TenantMembershipSummary {
                    id: default_t.id,
                    slug: default_t.slug.clone(),
                    display_name: default_t.display_name.clone(),
                    role: session.user.role,
                });
            }
            items.sort_by(|a, b| a.slug.cmp(&b.slug));
            items
        }
        DeviceStore::Postgres(pool) => {
            let rows = sqlx::query(
                "SELECT t.id, t.slug, t.display_name, m.role
                 FROM tenants t
                 JOIN tenant_memberships m ON m.tenant_id = t.id
                 WHERE m.user_id = $1
                 ORDER BY t.slug ASC",
            )
            .bind(session.user.id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            let mut items = Vec::with_capacity(rows.len());
            for row in rows {
                let role_str: String = row.try_get("role").map_err(|_| ApiError::Internal)?;
                if let Some(role) = AdminRole::from_str_name(&role_str) {
                    items.push(TenantMembershipSummary {
                        id: row.try_get("id").map_err(|_| ApiError::Internal)?,
                        slug: row.try_get("slug").map_err(|_| ApiError::Internal)?,
                        display_name: row
                            .try_get("display_name")
                            .map_err(|_| ApiError::Internal)?,
                        role,
                    });
                }
            }
            items
        }
    };
    Ok(Json(TenantListResponse {
        active_tenant_id: tenant.tenant_id,
        tenants,
    }))
}

fn validate_tenant_slug(raw: &str) -> Result<String, ApiError> {
    let slug = raw.trim().to_ascii_lowercase();
    if slug.len() < 2
        || slug.len() > 63
        || slug.starts_with('-')
        || slug.ends_with('-')
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(ApiError::BadRequest(
            "tenant slug must be 2-63 lowercase ASCII letters, digits, or hyphens".to_owned(),
        ));
    }
    Ok(slug)
}

/// Creates a new organization tenant and assigns the creating Owner as its Owner.
pub(crate) async fn create_tenant(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
    Json(req): Json<CreateTenantRequest>,
) -> Result<(StatusCode, Json<TenantRecord>), ApiError> {
    if !tenant.role.is_global_admin() {
        return Err(ApiError::Forbidden(
            "only an Owner or Global Admin may create a tenant".to_owned(),
        ));
    }
    let slug = validate_tenant_slug(&req.slug)?;
    let display_name = req.display_name.trim().to_owned();
    if display_name.is_empty() || display_name.len() > 120 {
        return Err(ApiError::BadRequest(
            "tenant display_name must be 1-120 characters".to_owned(),
        ));
    }
    let record = TenantRecord {
        id: Uuid::new_v4(),
        slug: slug.clone(),
        display_name,
        created_at: Utc::now(),
    };
    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if guard.tenancy.tenants.values().any(|t| t.slug == slug) {
                return Err(ApiError::BadRequest(format!(
                    "tenant slug '{slug}' already exists"
                )));
            }
            // Ensure creating operator retains explicit default-tenant membership too.
            guard
                .tenancy
                .memberships
                .entry((tenant.tenant_id, session.user.id))
                .or_insert(tenant.role);
            guard.tenancy.tenants.insert(record.id, record.clone());
            guard
                .tenancy
                .memberships
                .insert((record.id, session.user.id), AdminRole::Owner);
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let inserted = sqlx::query(
                "INSERT INTO tenants (id, slug, display_name, created_at)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (slug) DO NOTHING",
            )
            .bind(record.id)
            .bind(&record.slug)
            .bind(&record.display_name)
            .bind(record.created_at)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if inserted.rows_affected() == 0 {
                return Err(ApiError::BadRequest(format!(
                    "tenant slug '{slug}' already exists"
                )));
            }
            sqlx::query(
                "INSERT INTO tenant_memberships (tenant_id, user_id, role, created_at)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (tenant_id, user_id) DO NOTHING",
            )
            .bind(tenant.tenant_id)
            .bind(session.user.id)
            .bind(tenant.role.as_str())
            .bind(record.created_at)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            sqlx::query(
                "INSERT INTO tenant_memberships (tenant_id, user_id, role, created_at)
                 VALUES ($1, $2, 'owner', $3)
                 ON CONFLICT (tenant_id, user_id) DO NOTHING",
            )
            .bind(record.id)
            .bind(session.user.id)
            .bind(record.created_at)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
    }
    admin_auth::record_admin_audit_for_tenant(
        &state.store,
        tenant.tenant_id,
        Some(&session.user.email),
        "tenant_created",
        "success",
        &format!("tenant={} slug={}", record.id, record.slug),
    )
    .await;
    Ok((StatusCode::CREATED, Json(record)))
}

/// Switches the active tenant context bound to the current administrator session (RFC-0008-R1).
pub(crate) async fn select_session_tenant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(session): Extension<AdminSessionInfo>,
    Json(req): Json<SelectTenantRequest>,
) -> Result<Json<TenantMembershipSummary>, ApiError> {
    let raw_token = admin_auth::extract_session_token_header(&headers)
        .ok_or_else(|| ApiError::Unauthorized("missing admin session cookie".to_owned()))?;
    let token_hash = zorva_core::hash_token_hex(&raw_token);
    let summary = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let tenant_rec = guard
                .tenancy
                .tenants
                .get(&req.tenant_id)
                .cloned()
                .ok_or_else(|| ApiError::Forbidden("tenant does not exist".to_owned()))?;
            let role = guard
                .tenancy
                .memberships
                .get(&(req.tenant_id, session.user.id))
                .copied()
                .or_else(|| {
                    let has_any = guard
                        .tenancy
                        .memberships
                        .keys()
                        .any(|(_, uid)| *uid == session.user.id);
                    if req.tenant_id == DEFAULT_TENANT_ID && !has_any {
                        Some(session.user.role)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    ApiError::Forbidden(
                        "operator is not a member of the requested tenant".to_owned(),
                    )
                })?;
            if let Some(stored) = guard.admin_auth.sessions.get_mut(&token_hash) {
                stored.tenant_id = req.tenant_id;
            }
            TenantMembershipSummary {
                id: tenant_rec.id,
                slug: tenant_rec.slug,
                display_name: tenant_rec.display_name,
                role,
            }
        }
        DeviceStore::Postgres(pool) => {
            let row = sqlx::query(
                "SELECT t.id, t.slug, t.display_name, m.role
                 FROM tenants t
                 JOIN tenant_memberships m ON m.tenant_id = t.id
                 WHERE t.id = $1 AND m.user_id = $2",
            )
            .bind(req.tenant_id)
            .bind(session.user.id)
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| {
                ApiError::Forbidden("operator is not a member of the requested tenant".to_owned())
            })?;
            let role_str: String = row.try_get("role").map_err(|_| ApiError::Internal)?;
            let role = AdminRole::from_str_name(&role_str).ok_or_else(|| {
                ApiError::Forbidden("unrecognized tenant membership role".to_owned())
            })?;
            sqlx::query("UPDATE admin_sessions SET tenant_id = $2 WHERE session_token_hash = $1")
                .bind(&token_hash)
                .bind(req.tenant_id)
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
            TenantMembershipSummary {
                id: row.try_get("id").map_err(|_| ApiError::Internal)?,
                slug: row.try_get("slug").map_err(|_| ApiError::Internal)?,
                display_name: row
                    .try_get("display_name")
                    .map_err(|_| ApiError::Internal)?,
                role,
            }
        }
    };
    Ok(Json(summary))
}

/// Adds or updates an administrator's membership within a tenant (Owner in that tenant required).
#[expect(
    clippy::too_many_lines,
    reason = "Enforces atomic last-Owner protection and membership upsert in both stores"
)]
pub(crate) async fn upsert_tenant_member(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<TenantContext>,
    Path(id): Path<String>,
    Json(req): Json<UpsertTenantMemberRequest>,
) -> Result<StatusCode, ApiError> {
    let target_tenant = Uuid::parse_str(&id)
        .map_err(|_| ApiError::BadRequest(format!("invalid tenant UUID: {id}")))?;
    if target_tenant != tenant.tenant_id {
        return Err(cross_tenant_forbidden());
    }
    if !tenant.role.is_global_admin() {
        return Err(ApiError::Forbidden(
            "only a tenant Owner or Global Admin may manage tenant memberships".to_owned(),
        ));
    }
    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            if !guard.admin_auth.users.contains_key(&req.user_id) {
                return Err(ApiError::NotFound(format!(
                    "admin user {} not found",
                    req.user_id
                )));
            }
            let current_role = guard
                .tenancy
                .memberships
                .get(&(target_tenant, req.user_id))
                .copied();
            if current_role.is_some_and(AdminRole::is_global_admin) && !req.role.is_global_admin() {
                let owners = guard
                    .tenancy
                    .memberships
                    .iter()
                    .filter(|((tid, _), role)| *tid == target_tenant && role.is_global_admin())
                    .count();
                if owners <= 1 {
                    return Err(ApiError::Forbidden(
                        "the last tenant Owner or Global Admin cannot be demoted".to_owned(),
                    ));
                }
            }
            guard
                .tenancy
                .memberships
                .insert((target_tenant, req.user_id), req.role);
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            sqlx::query("LOCK TABLE tenant_memberships IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?;
            let user_exists: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM admin_users WHERE id = $1)")
                    .bind(req.user_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|_| ApiError::Internal)?;
            if !user_exists {
                return Err(ApiError::NotFound(format!(
                    "admin user {} not found",
                    req.user_id
                )));
            }
            let current_role: Option<String> = sqlx::query_scalar(
                "SELECT role FROM tenant_memberships WHERE tenant_id = $1 AND user_id = $2",
            )
            .bind(target_tenant)
            .bind(req.user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            if current_role
                .as_deref()
                .and_then(AdminRole::from_str_name)
                .is_some_and(AdminRole::is_global_admin)
                && !req.role.is_global_admin()
            {
                let owners: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM tenant_memberships WHERE tenant_id = $1 AND role IN ('owner', 'global_admin')",
                )
                .bind(target_tenant)
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| ApiError::Internal)?;
                if owners <= 1 {
                    return Err(ApiError::Forbidden(
                        "the last tenant Owner or Global Admin cannot be demoted".to_owned(),
                    ));
                }
            }
            sqlx::query(
                "INSERT INTO tenant_memberships (tenant_id, user_id, role, created_at)
                 VALUES ($1, $2, $3, now())
                 ON CONFLICT (tenant_id, user_id) DO UPDATE SET role = EXCLUDED.role",
            )
            .bind(target_tenant)
            .bind(req.user_id)
            .bind(req.role.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
        }
    }
    admin_auth::record_admin_audit_for_tenant(
        &state.store,
        target_tenant,
        Some(&session.user.email),
        "tenant_member_updated",
        "success",
        &format!(
            "tenant={target_tenant} user={} role={}",
            req.user_id,
            req.role.as_str()
        ),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceListResponse, build_router};
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;
    use zorva_core::{
        AdminRole, CreateEnrollmentCodeRequest, DeviceId, DeviceSpec, EnrollmentCodeView,
        PrivateResource, PrivateResourceKind, UpsertGroupRequest,
    };

    #[expect(
        clippy::too_many_lines,
        reason = "End-to-end verification of RFC-0008 tenant isolation across memory and PostgreSQL"
    )]
    async fn exercise_tenant_isolation(state: AppState) {
        let app = build_router(state.clone(), &[]);
        // Admin A owns the default tenant AND creates Tenant B.
        let (cookie_a, csrf_a) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        // Admin C belongs ONLY to the default tenant (never added to Tenant B).
        let (cookie_default_only, csrf_default_only) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;

        // 1. Default tenant exists and preserves existing device registrations (RFC-0008-R8).
        let dev_default = DeviceId::new();
        crate::tests::register_test_device(&app, dev_default, "default-host-01").await;

        let tenants_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/tenants")
                    .header(header::COOKIE, &cookie_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tenants_resp.status(), StatusCode::OK);
        let list: TenantListResponse = serde_json::from_slice(
            &axum::body::to_bytes(tenants_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(list.active_tenant_id, DEFAULT_TENANT_ID);

        // 2. Create Tenant B.
        let create_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tenants")
                    .header(header::COOKIE, &cookie_a)
                    .header("x-csrf-token", &csrf_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&CreateTenantRequest {
                            slug: "acme-corp".to_owned(),
                            display_name: "Acme Corp".to_owned(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::CREATED);
        let tenant_b: TenantRecord = serde_json::from_slice(
            &axum::body::to_bytes(create_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_ne!(tenant_b.id, DEFAULT_TENANT_ID);

        // 3. Operator without membership in Tenant B gets 403 Forbidden (RFC-0008-R1, R11).
        let unauth_select = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tenants/select")
                    .header(header::COOKIE, &cookie_default_only)
                    .header("x-csrf-token", &csrf_default_only)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&SelectTenantRequest {
                            tenant_id: tenant_b.id,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_select.status(), StatusCode::FORBIDDEN);

        let unauth_header = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/devices")
                    .header(header::COOKIE, &cookie_default_only)
                    .header(TENANT_HEADER_NAME, tenant_b.id.to_string())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_header.status(), StatusCode::FORBIDDEN);

        // 4. Switch Admin A's session to Tenant B and verify Default tenant's device is invisible
        //    in lists and returns RFC 9457 403 Forbidden on direct read & write (RFC-0008-R3).
        let select_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/tenants/select")
                    .header(header::COOKIE, &cookie_a)
                    .header("x-csrf-token", &csrf_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&SelectTenantRequest {
                            tenant_id: tenant_b.id,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(select_resp.status(), StatusCode::OK);

        let b_devices_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/devices")
                    .header(header::COOKIE, &cookie_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(b_devices_resp.status(), StatusCode::OK);
        let b_devices: DeviceListResponse = serde_json::from_slice(
            &axum::body::to_bytes(b_devices_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(b_devices.devices.len(), 0);

        let cross_read = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{dev_default}"))
                    .header(header::COOKIE, &cookie_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_read.status(), StatusCode::FORBIDDEN);

        let cross_write = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/devices/{dev_default}/revoke"))
                    .header(header::COOKIE, &cookie_a)
                    .header("x-csrf-token", &csrf_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_write.status(), StatusCode::FORBIDDEN);

        // 5. Cross-tenant group creation referencing Default tenant's device returns 403 (RFC-0008-R6).
        let bad_group = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/groups")
                    .header(header::COOKIE, &cookie_a)
                    .header("x-csrf-token", &csrf_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&UpsertGroupRequest {
                            name: "cross-tenant-group".to_owned(),
                            priority: Some(10),
                            tags: vec![],
                            spec: DeviceSpec::default(),
                            pack_id: None,
                            pack_version: None,
                            check_overrides: vec![],
                            device_ids: vec![dev_default],
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_group.status(), StatusCode::FORBIDDEN);

        // 6. Enrollment code issued inside Tenant B enrolls a device strictly into Tenant B (RFC-0008-R4, R5).
        let code_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/enrollment-codes")
                    .header(header::COOKIE, &cookie_a)
                    .header("x-csrf-token", &csrf_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&CreateEnrollmentCodeRequest {
                            max_uses: Some(2),
                            expires_in_hours: Some(24),
                            default_pack_id: None,
                            api_url: None,
                            prefer_public_origin: None,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(code_resp.status(), StatusCode::CREATED);
        let code_view: EnrollmentCodeView = serde_json::from_slice(
            &axum::body::to_bytes(code_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let bundle = zorva_core::EnrollmentCodeBundle::decode_compact(
            code_view.compact_code.as_deref().unwrap(),
        )
        .unwrap();

        // Default-tenant operator cannot revoke Tenant B's enrollment code (403).
        let cross_code_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/v1/enrollment-codes/{}", code_view.code_id))
                    .header(header::COOKIE, &cookie_default_only)
                    .header("x-csrf-token", &csrf_default_only)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_code_del.status(), StatusCode::FORBIDDEN);

        // Enroll a device using Tenant B's code.
        let dev_b = DeviceId::new();
        let enroll_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/enroll/code")
                    .header("x-enrollment-token", &bundle.token)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&zorva_core::CodeEnrollRequest {
                            device_id: dev_b,
                            hostname: "acme-workstation-01".to_owned(),
                            token: bundle.token.clone(),
                            ca_fingerprint_sha256: None,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(enroll_resp.status(), StatusCode::CREATED);
        assert_eq!(
            resolve_device_tenant(&state.store, dev_b).await.unwrap(),
            Some(tenant_b.id)
        );

        // Tenant B sees only dev_b; Default tenant sees only dev_default and gets 403 on dev_b.
        let b_list: DeviceListResponse = serde_json::from_slice(
            &axum::body::to_bytes(
                app.clone()
                    .oneshot(
                        Request::builder()
                            .uri("/api/v1/devices")
                            .header(header::COOKIE, &cookie_a)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .into_body(),
                64 * 1024,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(b_list.devices.len(), 1);
        assert_eq!(b_list.devices[0].id, dev_b);

        let default_reads_b = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/devices/{dev_b}"))
                    .header(header::COOKIE, &cookie_default_only)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(default_reads_b.status(), StatusCode::FORBIDDEN);

        // 7. Tenant B private mesh resource cannot be modified or deleted by Default tenant.
        let res_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/mesh/resources")
                    .header(header::COOKIE, &cookie_a)
                    .header("x-csrf-token", &csrf_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&PrivateResource {
                            resource_id: "acme-db".to_owned(),
                            name: "Acme DB".to_owned(),
                            kind: PrivateResourceKind::SubnetCidr,
                            target: "10.99.0.0/24".to_owned(),
                            dns_alias: None,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_resp.status(), StatusCode::CREATED);

        let cross_res_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/v1/mesh/resources/acme-db")
                    .header(header::COOKIE, &cookie_default_only)
                    .header("x-csrf-token", &csrf_default_only)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_res_del.status(), StatusCode::FORBIDDEN);

        // Percent-encoded resource IDs must also be blocked at the tenant boundary.
        let encoded_res_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/v1/mesh/resources/%61cme-db")
                    .header(header::COOKIE, &cookie_default_only)
                    .header("x-csrf-token", &csrf_default_only)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(encoded_res_del.status(), StatusCode::FORBIDDEN);

        // Demoting the sole Owner of Tenant B via membership upsert must be rejected.
        let me_a_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/me")
                    .header(header::COOKIE, &cookie_a)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let me_a: zorva_core::AdminSessionInfo = serde_json::from_slice(
            &axum::body::to_bytes(me_a_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let demote_sole_owner = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/tenants/{}/members", tenant_b.id))
                    .header(header::COOKIE, &cookie_a)
                    .header("x-csrf-token", &csrf_a)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&UpsertTenantMemberRequest {
                            user_id: me_a.user.id,
                            role: AdminRole::Viewer,
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(demote_sole_owner.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn memory_multi_tenant_isolation_blocks_cross_tenant_reads_writes_and_links() {
        exercise_tenant_isolation(AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_multi_tenant_isolation_enforces_db_constraints_and_api_boundaries() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("connect postgres");
        exercise_tenant_isolation(state.clone()).await;

        // Verify PostgreSQL composite FK rejects cross-tenant device_group_members directly (RFC-0008-R6).
        let DeviceStore::Postgres(pool) = &state.store else {
            unreachable!();
        };
        let other_tenant = Uuid::new_v4();
        sqlx::query("INSERT INTO tenants (id, slug, display_name) VALUES ($1, $2, 'DB Check')")
            .bind(other_tenant)
            .bind(format!("db-fk-{}", &other_tenant.to_string()[..8]))
            .execute(pool)
            .await
            .expect("insert second tenant");
        let dev_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO devices (id, tenant_id, hostname, platform, form_factor, enrollment, spec, status, updated_at)
             VALUES ($1, $2, 'fk-host', '\"fedora_workstation\"', '\"desktop\"', '\"enrolled\"', '{}'::jsonb, '{}'::jsonb, now())",
        )
        .bind(dev_id)
        .bind(DEFAULT_TENANT_ID)
        .execute(pool)
        .await
        .expect("insert device in default tenant");
        let group_id = format!("grp-{}", Uuid::new_v4());
        sqlx::query(
            "INSERT INTO device_groups (group_id, tenant_id, name, priority, tags, spec, check_overrides, created_at)
             VALUES ($1, $2, 'other-grp', 10, '[]'::jsonb, '{}'::jsonb, '[]'::jsonb, now())",
        )
        .bind(&group_id)
        .bind(other_tenant)
        .execute(pool)
        .await
        .expect("insert group in other tenant");
        let cross_insert = sqlx::query(
            "INSERT INTO device_group_members (group_id, tenant_id, device_id) VALUES ($1, $2, $3)",
        )
        .bind(&group_id)
        .bind(other_tenant)
        .bind(dev_id)
        .execute(pool)
        .await;
        assert!(
            cross_insert.is_err(),
            "PostgreSQL composite FK must reject cross-tenant group membership"
        );
    }
}
