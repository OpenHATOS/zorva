use crate::{
    ApiError, AppState, DeviceStore, fleet, parse_device_id, require_device_tls_identity,
    tls::TlsPeer,
};
use axum::{
    Extension, Json,
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
};
use chrono::Utc;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use zorva_core::{
    AccessGrant, AdminSessionInfo, CheckId, CompiledPacketRule, DeviceId, DnsRecord,
    MESH_OVERLAY_HOST_COUNT, MeshCertRequest, MeshCertResponse, MeshNodeConfig, MeshProvider,
    MeshRegisterRequest, NetworkMapPayload, PrivateResource, PrivateResourceKind, SignedNetworkMap,
    allocate_overlay_ips, resolve_excepted_checks_for_device, sign_network_map,
};

/// Native Rust `WireGuard` coordination provider.
#[derive(Debug, Default)]
pub struct NativeWireGuardProvider;

impl MeshProvider for NativeWireGuardProvider {
    fn provider_name(&self) -> &'static str {
        "native-wireguard"
    }
}

#[derive(Debug, Default)]
pub(crate) struct MemoryMeshState {
    pub nodes: HashMap<DeviceId, MeshNodeConfig>,
    pub resources: HashMap<String, PrivateResource>,
    pub grants: HashMap<String, AccessGrant>,
    pub approved_subnets: HashMap<DeviceId, Vec<String>>,
    pub certs: Vec<MeshCertResponse>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApproveSubnetsRequest {
    pub subnets: Vec<String>,
}

// Schema-only copies keep OpenAPI tooling out of the permissive client crate.
#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to generate the OpenAPI schema")]
#[serde(rename_all = "snake_case")]
enum PrivateResourceKindSchema {
    Node,
    SubnetCidr,
    DnsAlias,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to generate the OpenAPI schema")]
struct PrivateResourceSchema {
    resource_id: String,
    name: String,
    kind: PrivateResourceKindSchema,
    target: String,
    dns_alias: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to generate the OpenAPI schema")]
#[serde(rename_all = "snake_case")]
enum RequiredMeshStateSchema {
    Compliant,
    AtRisk,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to generate the OpenAPI schema")]
struct PosturePredicateSchema {
    require_state: Option<RequiredMeshStateSchema>,
    #[serde(default)]
    require_checks: Vec<String>,
    #[serde(default)]
    allow_excepted: bool,
    max_result_age_secs: Option<i64>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to generate the OpenAPI schema")]
struct AccessGrantSchema {
    grant_id: String,
    name: String,
    #[serde(default)]
    source_groups: Vec<String>,
    #[serde(default)]
    destination_resources: Vec<String>,
    #[serde(default)]
    ports: Vec<String>,
    #[serde(default)]
    posture: PosturePredicateSchema,
    #[schema(format = DateTime)]
    expires_at: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to generate the OpenAPI schema")]
struct MeshNodeConfigSchema {
    #[schema(format = "uuid")]
    device_id: String,
    #[schema(format = Ipv4)]
    ipv4_cgnat: String,
    #[schema(format = Ipv6)]
    ipv6_ula: Option<String>,
    wireguard_pubkey: String,
    #[serde(default)]
    endpoints: Vec<String>,
    #[serde(default)]
    advertised_subnets: Vec<String>,
    magic_dns_label: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe mesh registration")]
struct MeshRegisterRequestSchema {
    #[schema(format = "uuid")]
    device_id: String,
    wireguard_pubkey: String,
    #[serde(default)]
    endpoints: Vec<String>,
    #[serde(default)]
    advertised_subnets: Vec<String>,
    magic_dns_label: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe network maps")]
struct MeshDnsRecordSchema {
    fqdn: String,
    #[schema(format = Ipv4)]
    ipv4: String,
    #[schema(format = Ipv6)]
    ipv6: Option<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe network maps")]
struct MeshPacketRuleSchema {
    grant_id: String,
    destination: String,
    ports: Vec<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe network maps")]
struct MeshIngressRuleSchema {
    source: String,
    ports: Vec<String>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe network maps")]
struct NetworkMapPayloadSchema {
    self_node: MeshNodeConfigSchema,
    peers: Vec<MeshNodeConfigSchema>,
    dns_records: Vec<MeshDnsRecordSchema>,
    packet_rules: Vec<MeshPacketRuleSchema>,
    #[serde(default)]
    ingress_rules: Vec<MeshIngressRuleSchema>,
    #[schema(format = DateTime)]
    compiled_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe signed network maps")]
struct SignedNetworkMapSchema {
    payload: NetworkMapPayloadSchema,
    key_id: String,
    signature_b64: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe mesh certificates")]
struct MeshCertRequestSchema {
    #[schema(format = "uuid")]
    device_id: String,
    fqdn: String,
    public_key_b64: String,
    ttl_hours: Option<i64>,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe mesh certificates")]
struct MeshCertResponseSchema {
    cert_id: String,
    #[schema(format = "uuid")]
    device_id: String,
    fqdn: String,
    cert_pem: String,
    ca_pem: String,
    #[schema(format = DateTime)]
    expires_at: String,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to describe relay tickets")]
struct RelayTicketSchema {
    #[schema(format = Password)]
    token: String,
    expires_at: i64,
}

#[derive(utoipa::ToSchema)]
#[expect(dead_code, reason = "used to generate the OpenAPI schema")]
struct ApproveSubnetsRequestSchema {
    /// IPv4 or IPv6 CIDRs approved for the node.
    subnets: Vec<String>,
}

/// Registers a device's `WireGuard` public key and endpoints and allocates overlay IPs (`POST /api/v1/mesh/register`).
///
/// # Errors
///
/// Returns [`ApiError`] if the device is unknown or validation fails.
#[utoipa::path(post, path = "/api/v1/mesh/register", security(("device_certificate" = [])),
    request_body = MeshRegisterRequestSchema,
    responses((status = 200, description = "Registered mesh node", body = MeshNodeConfigSchema),
              (status = 400, description = "Invalid node configuration"),
              (status = 401, description = "Missing or unrecognized device certificate"),
              (status = 403, description = "Certificate or device is revoked, expired, or belongs to another device"),
              (status = 404, description = "Device not found"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn register_mesh_node(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<TlsPeer>>>,
    Json(req): Json<MeshRegisterRequest>,
) -> Result<Json<MeshNodeConfig>, ApiError> {
    require_device_tls_identity(&state.store, req.device_id, peer).await?;
    let reserved = management_reservations(state.public_enroll());
    match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let hostname = guard
                .devices
                .get(&req.device_id)
                .map(|d| d.record.hostname.clone())
                .ok_or_else(|| ApiError::NotFound(format!("device {} not found", req.device_id)))?;
            let node = build_mesh_node(
                req,
                &hostname,
                guard.mesh.nodes.values(),
                guard.bootstrap.assignments.values(),
                &reserved,
            )?;
            guard.mesh.nodes.insert(node.device_id, node.clone());
            Ok(Json(node))
        }
        DeviceStore::Postgres(pool) => {
            Ok(Json(register_postgres_node(pool, req, &reserved).await?))
        }
    }
}

pub(crate) fn literal_management_address(origin: &str) -> Option<std::net::IpAddr> {
    reqwest::Url::parse(origin).ok().and_then(|url| {
        url.host_str().and_then(|host| {
            host.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .ok()
        })
    })
}

pub(crate) fn normalize_management_address(address: std::net::IpAddr) -> std::net::IpAddr {
    match address {
        std::net::IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(address, std::net::IpAddr::V4),
        std::net::IpAddr::V4(_) => address,
    }
}

pub(crate) fn management_reservations(
    config: Option<&crate::PublicEnrollConfig>,
) -> HashSet<std::net::IpAddr> {
    let Some(config) = config else {
        return HashSet::new();
    };
    config
        .private_management_ips
        .iter()
        .copied()
        .chain(literal_management_address(&config.private_management_url))
        .map(normalize_management_address)
        .collect()
}

fn build_mesh_node<'a>(
    req: MeshRegisterRequest,
    hostname: &str,
    existing: impl Iterator<Item = &'a MeshNodeConfig>,
    bootstrap_assignments: impl Iterator<Item = &'a crate::bootstrap_alloc::BootstrapAssignment>,
    reserved: &HashSet<std::net::IpAddr>,
) -> Result<MeshNodeConfig, ApiError> {
    let mut used_v4 = HashSet::new();
    let mut used_v6 = HashSet::new();
    let mut previous = None;
    let mut bootstrap_for_device = None;
    let label = req
        .magic_dns_label
        .unwrap_or_else(|| sanitize_dns_label(hostname));
    for assignment in bootstrap_assignments {
        if assignment.device_id == req.device_id {
            bootstrap_for_device = Some(assignment);
            continue;
        }
        if assignment.wireguard_pubkey == req.wireguard_pubkey {
            return Err(ApiError::BadRequest(
                "mesh public key conflicts with a bootstrap assignment".to_owned(),
            ));
        }
        used_v4.insert(assignment.ipv4_cgnat);
        used_v6.extend(assignment.ipv6_ula);
    }
    for node in existing {
        if node.device_id == req.device_id {
            previous = Some(node);
            continue;
        }
        if node.magic_dns_label == label {
            return Err(ApiError::BadRequest(
                "mesh DNS label is already in use".to_owned(),
            ));
        }
        if node.wireguard_pubkey == req.wireguard_pubkey {
            return Err(ApiError::BadRequest(
                "mesh public key is already in use".to_owned(),
            ));
        }
        used_v4.insert(node.ipv4_cgnat);
        used_v6.extend(node.ipv6_ula);
    }
    let (ipv4_cgnat, ipv6_ula) = if let Some(assignment) = bootstrap_for_device {
        if assignment.state == crate::bootstrap_alloc::BootstrapAssignmentState::Conflict {
            return Err(ApiError::BadRequest(
                "existing bootstrap address assignment is in conflict".to_owned(),
            ));
        }
        if assignment.state == crate::bootstrap_alloc::BootstrapAssignmentState::Removing {
            return Err(ApiError::BadRequest(
                "existing bootstrap address assignment is being removed".to_owned(),
            ));
        }
        if reserved.contains(&assignment.ipv4_cgnat.into())
            || assignment
                .ipv6_ula
                .is_some_and(|address| reserved.contains(&address.into()))
        {
            return Err(ApiError::BadRequest(
                "existing bootstrap address conflicts with the private management address"
                    .to_owned(),
            ));
        }
        if assignment.wireguard_pubkey != req.wireguard_pubkey {
            return Err(ApiError::BadRequest(
                "mesh public key does not match the device bootstrap assignment".to_owned(),
            ));
        }
        (assignment.ipv4_cgnat, assignment.ipv6_ula)
    } else if let Some(node) = previous {
        if reserved.contains(&node.ipv4_cgnat.into())
            || node
                .ipv6_ula
                .is_some_and(|address| reserved.contains(&address.into()))
        {
            return Err(ApiError::BadRequest(
                "existing mesh address conflicts with the private management address".to_owned(),
            ));
        }
        (node.ipv4_cgnat, node.ipv6_ula)
    } else {
        let (v4, v6) = (0..MESH_OVERLAY_HOST_COUNT)
            .map(allocate_overlay_ips)
            .find(|(v4, v6)| {
                !used_v4.contains(v4)
                    && !used_v6.contains(v6)
                    && !reserved.contains(&(*v4).into())
                    && !reserved.contains(&(*v6).into())
            })
            .ok_or_else(|| ApiError::BadRequest("mesh address pool is full".to_owned()))?;
        (v4, Some(v6))
    };
    let node = MeshNodeConfig {
        device_id: req.device_id,
        ipv4_cgnat,
        ipv6_ula,
        wireguard_pubkey: req.wireguard_pubkey,
        endpoints: req.endpoints,
        advertised_subnets: req.advertised_subnets,
        magic_dns_label: label,
    };
    node.validate()
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    Ok(node)
}

async fn register_postgres_node(
    pool: &sqlx::PgPool,
    req: MeshRegisterRequest,
    reserved: &HashSet<std::net::IpAddr>,
) -> Result<MeshNodeConfig, ApiError> {
    let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
    // Keep address selection and registration exclusive across server processes.
    sqlx::query("LOCK TABLE bootstrap_address_assignments, mesh_nodes IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?;
    let hostname: String = sqlx::query_scalar("SELECT hostname FROM devices WHERE id = $1")
        .bind(req.device_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| ApiError::Internal)?
        .ok_or_else(|| ApiError::NotFound(format!("device {} not found", req.device_id)))?;
    let existing: Vec<sqlx::types::Json<MeshNodeConfig>> =
        sqlx::query_scalar("SELECT config FROM mesh_nodes")
            .fetch_all(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
    let bootstrap_rows = sqlx::query(
        "SELECT device_id, ipv4_cgnat, ipv6_ula, wireguard_pubkey, identity_sha256, code_hash, state, generation, conflict_reason, recovery_response_json, recovery_expires_at, created_at, updated_at
         FROM bootstrap_address_assignments",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(|_| ApiError::Internal)?;
    let bootstrap_assignments: Vec<crate::bootstrap_alloc::BootstrapAssignment> = bootstrap_rows
        .into_iter()
        .map(|row| {
            use sqlx::Row as _;
            let id: uuid::Uuid = row.try_get("device_id").map_err(|_| ApiError::Internal)?;
            let ipv4: String = row.try_get("ipv4_cgnat").map_err(|_| ApiError::Internal)?;
            let ipv6: Option<String> = row.try_get("ipv6_ula").map_err(|_| ApiError::Internal)?;
            let state_str: String = row.try_get("state").map_err(|_| ApiError::Internal)?;
            Ok(crate::bootstrap_alloc::BootstrapAssignment {
                device_id: DeviceId::from_uuid(id),
                ipv4_cgnat: ipv4.parse().map_err(|_| ApiError::Internal)?,
                ipv6_ula: ipv6
                    .map(|s| s.parse())
                    .transpose()
                    .map_err(|_| ApiError::Internal)?,
                wireguard_pubkey: row
                    .try_get("wireguard_pubkey")
                    .map_err(|_| ApiError::Internal)?,
                identity_sha256: row
                    .try_get("identity_sha256")
                    .map_err(|_| ApiError::Internal)?,
                code_hash: row.try_get("code_hash").map_err(|_| ApiError::Internal)?,
                state: crate::bootstrap_alloc::BootstrapAssignmentState::parse(&state_str)
                    .ok_or(ApiError::Internal)?,
                generation: row.try_get("generation").map_err(|_| ApiError::Internal)?,
                conflict_reason: row
                    .try_get("conflict_reason")
                    .map_err(|_| ApiError::Internal)?,
                recovery_response: None,
                recovery_expires_at: row
                    .try_get("recovery_expires_at")
                    .map_err(|_| ApiError::Internal)?,
                created_at: row.try_get("created_at").map_err(|_| ApiError::Internal)?,
                updated_at: row.try_get("updated_at").map_err(|_| ApiError::Internal)?,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let node = build_mesh_node(
        req,
        &hostname,
        existing.iter().map(|item| &item.0),
        bootstrap_assignments.iter(),
        reserved,
    )?;
    sqlx::query(
        "INSERT INTO mesh_nodes (device_id, tenant_id, ipv4_cgnat, ipv6_ula, wireguard_pubkey, magic_dns_label, config, updated_at)
         VALUES ($1, COALESCE((SELECT tenant_id FROM devices WHERE id = $1), $7), $2, $3, $4, $5, $6, now()) ON CONFLICT (device_id) DO UPDATE SET
         wireguard_pubkey = EXCLUDED.wireguard_pubkey, magic_dns_label = EXCLUDED.magic_dns_label,
         config = EXCLUDED.config, updated_at = EXCLUDED.updated_at",
    )
    .bind(node.device_id.as_uuid())
    .bind(node.ipv4_cgnat.to_string())
    .bind(node.ipv6_ula.map(|ip| ip.to_string()))
    .bind(&node.wireguard_pubkey)
    .bind(&node.magic_dns_label)
    .bind(sqlx::types::Json(&node))
    .bind(crate::tenancy::DEFAULT_TENANT_ID)
    .execute(&mut *tx).await.map_err(|_| ApiError::Internal)?;
    tx.commit().await.map_err(|_| ApiError::Internal)?;
    Ok(node)
}

/// Compiles and Ed25519-signs the device's posture-gated Network Map (`GET /api/v1/mesh/map/{id}`).
///
/// # Errors
///
/// Returns [`ApiError`] if the node is not registered or signing fails.
#[utoipa::path(get, path = "/api/v1/mesh/map/{id}", security(("device_certificate" = [])),
    params(("id" = String, Path, description = "Device UUID")),
    responses((status = 200, description = "Signed network map", body = SignedNetworkMapSchema),
              (status = 400, description = "Invalid device UUID"),
              (status = 401, description = "Missing or unrecognized device certificate"),
              (status = 403, description = "Certificate or device is revoked, expired, or belongs to another device"),
              (status = 404, description = "Device or mesh node not found"),
              (status = 500, description = "Store or signing failure")))]
pub(crate) async fn get_network_map(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<TlsPeer>>>,
    Path(raw_id): Path<String>,
) -> Result<Json<SignedNetworkMap>, ApiError> {
    let device_id = parse_device_id(&raw_id)?;
    require_device_tls_identity(&state.store, device_id, peer).await?;
    let now = Utc::now();

    let payload = match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            let device_tenant = guard.tenancy.device_tenant(device_id);
            let scoped_mesh = MemoryMeshState {
                nodes: guard
                    .mesh
                    .nodes
                    .iter()
                    .filter(|(id, _)| guard.tenancy.device_tenant(**id) == device_tenant)
                    .map(|(id, node)| (*id, node.clone()))
                    .collect(),
                approved_subnets: guard
                    .mesh
                    .approved_subnets
                    .iter()
                    .filter(|(id, _)| guard.tenancy.device_tenant(**id) == device_tenant)
                    .map(|(id, subnets)| (*id, subnets.clone()))
                    .collect(),
                resources: guard
                    .mesh
                    .resources
                    .iter()
                    .filter(|(rid, _)| guard.tenancy.mesh_resource_tenant(rid) == device_tenant)
                    .map(|(rid, res)| (rid.clone(), res.clone()))
                    .collect(),
                grants: guard
                    .mesh
                    .grants
                    .iter()
                    .filter(|(gid, _)| guard.tenancy.mesh_grant_tenant(gid) == device_tenant)
                    .map(|(gid, grant)| (gid.clone(), grant.clone()))
                    .collect(),
                certs: Vec::new(),
            };
            let (status, groups, excepted) = memory_posture(&guard, device_id, now)?;
            let mut payload =
                compile_network_map(&scoped_mesh, device_id, &status, &groups, &excepted, now)?;
            let inbound = inbound_grants(&scoped_mesh, device_id, now);
            for node in scoped_mesh
                .nodes
                .values()
                .filter(|node| node.device_id != device_id)
            {
                if inbound.is_empty()
                    || !guard.devices.get(&node.device_id).is_some_and(|device| {
                        device.record.enrollment == zorva_core::EnrollmentState::Enrolled
                    })
                {
                    continue;
                }
                let (status, groups, excepted) = memory_posture(&guard, node.device_id, now)?;
                add_ingress(
                    &mut payload,
                    node,
                    &inbound,
                    &status,
                    &groups,
                    &excepted,
                    now,
                );
            }
            payload
        }
        DeviceStore::Postgres(pool) => {
            compile_postgres_network_map(&state.store, pool, device_id, now).await?
        }
    };

    let active_key = {
        let guard = state.signing_keys.read().await;
        guard.last().cloned().ok_or(ApiError::Internal)?
    };
    let signed = sign_network_map(&active_key, payload).map_err(|_| ApiError::Internal)?;
    Ok(Json(signed))
}

type Posture = (zorva_core::DeviceStatus, HashSet<String>, BTreeSet<CheckId>);

fn memory_posture(
    guard: &crate::MemoryStore,
    device_id: DeviceId,
    now: chrono::DateTime<Utc>,
) -> Result<Posture, ApiError> {
    let dev_rec = guard
        .devices
        .get(&device_id)
        .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;

    let mut dev_status = dev_rec.record.status.clone();
    let current = fleet::memory_policy_without_exceptions(guard, device_id, &dev_rec.record.spec)
        .ok()
        .filter(|policy| {
            crate::check_results_match_policy(&policy.checks, &dev_status.check_results)
        })
        .and_then(|policy| zorva_core::check_policy_fingerprint(&policy.checks).ok());
    if dev_status.check_results_complete != Some(true)
        || current.as_deref() != dev_status.check_policy_fingerprint.as_deref()
        || current.is_none()
    {
        dev_status.check_results_complete = Some(false);
        dev_status.state = zorva_core::DeviceState::Stale;
        dev_status.compliant = false;
    }
    crate::project_device_last_seen(&mut dev_status, now);
    let all_exceptions: Vec<zorva_core::CheckException> =
        guard.exceptions.exceptions.values().cloned().collect();
    let group_ids: Vec<String> = guard
        .fleet
        .groups
        .values()
        .filter(|g| g.device_ids.contains(&device_id))
        .map(|g| g.group_id.clone())
        .collect();
    let group_names: Vec<String> = guard
        .fleet
        .groups
        .values()
        .filter(|g| g.device_ids.contains(&device_id))
        .flat_map(|g| std::iter::once(g.name.clone()).chain(g.tags.iter().cloned()))
        .collect();

    let excepted_ids: BTreeSet<CheckId> =
        resolve_excepted_checks_for_device(&all_exceptions, device_id, &group_ids, now)
            .into_keys()
            .collect();

    if dev_status.check_results_complete == Some(true) {
        let mut catalog = guard.checks.catalog.clone();
        if let Some(device_catalog) = guard.checks.device_catalogs.get(&device_id) {
            catalog.extend(device_catalog.clone());
        }
        let (state, _) = crate::checks_store::score_device_results(
            (device_id, dev_rec.record.platform),
            &dev_status.check_results,
            &guard.checks.status_since,
            &catalog,
            &excepted_ids,
            dev_status.last_seen,
            now,
        );
        dev_status.state = state;
        dev_status.compliant = state == zorva_core::DeviceState::Compliant;
    }

    let source_groups = group_ids.into_iter().chain(group_names).collect();
    Ok((dev_status, source_groups, excepted_ids))
}

fn inbound_grants(
    mesh: &MemoryMeshState,
    device: DeviceId,
    now: chrono::DateTime<Utc>,
) -> Vec<&AccessGrant> {
    let target = device.to_string();
    mesh.grants
        .values()
        .filter(|grant| {
            grant.expires_at.is_none_or(|expires| expires > now)
                && grant.destination_resources.iter().any(|id| {
                    mesh.resources.get(id).is_some_and(|resource| {
                        resource.kind == PrivateResourceKind::Node && resource.target == target
                    })
                })
        })
        .collect()
}

fn add_ingress(
    payload: &mut NetworkMapPayload,
    peer: &MeshNodeConfig,
    inbound: &[&AccessGrant],
    status: &zorva_core::DeviceStatus,
    groups: &HashSet<String>,
    excepted: &BTreeSet<CheckId>,
    now: chrono::DateTime<Utc>,
) {
    let mut ports = BTreeSet::new();
    for grant in inbound {
        if grant_applies(grant, status, groups, excepted, now) {
            ports.extend(grant.ports.iter().cloned());
        }
    }
    if ports.is_empty() {
        return;
    }
    for source in
        std::iter::once(peer.ipv4_cgnat.into()).chain(peer.ipv6_ula.map(std::net::IpAddr::from))
    {
        payload.ingress_rules.push(zorva_core::MeshIngressRule {
            source,
            ports: ports.iter().cloned().collect(),
        });
    }
    if !payload
        .peers
        .iter()
        .any(|node| node.device_id == peer.device_id)
    {
        let mut peer = peer.clone();
        peer.advertised_subnets.clear();
        payload.peers.push(peer);
    }
}

fn grant_applies(
    grant: &AccessGrant,
    status: &zorva_core::DeviceStatus,
    groups: &HashSet<String>,
    excepted: &BTreeSet<CheckId>,
    now: chrono::DateTime<Utc>,
) -> bool {
    grant.expires_at.is_none_or(|expires| expires > now)
        && (grant.source_groups.is_empty()
            || grant
                .source_groups
                .iter()
                .any(|group| groups.contains(group)))
        && grant.posture.matches_at(status, excepted, now)
}

fn compile_network_map(
    mesh: &MemoryMeshState,
    device_id: DeviceId,
    dev_status: &zorva_core::DeviceStatus,
    group_names: &HashSet<String>,
    excepted_ids: &BTreeSet<CheckId>,
    now: chrono::DateTime<Utc>,
) -> Result<NetworkMapPayload, ApiError> {
    let self_node = mesh
        .nodes
        .get(&device_id)
        .cloned()
        .ok_or_else(|| ApiError::NotFound(format!("mesh node {device_id} not found")))?;
    let mut allowed_peer_ids = HashSet::new();
    let mut packet_rules = Vec::new();
    let mut dns_records = vec![DnsRecord {
        fqdn: format!("{}.mesh.internal", self_node.magic_dns_label),
        ipv4: self_node.ipv4_cgnat,
        ipv6: self_node.ipv6_ula,
    }];

    for grant in mesh.grants.values() {
        if !grant_applies(grant, dev_status, group_names, excepted_ids, now) {
            continue;
        }

        for res_id in &grant.destination_resources {
            if let Some(res) = mesh.resources.get(res_id) {
                if res.kind == PrivateResourceKind::Node
                    && let Ok(peer_uuid) = uuid::Uuid::parse_str(&res.target)
                {
                    let peer_id = DeviceId::from_uuid(peer_uuid);
                    if peer_id != device_id
                        && let Some(peer_node) = mesh.nodes.get(&peer_id)
                    {
                        allowed_peer_ids.insert(peer_id);
                        packet_rules.push(CompiledPacketRule {
                            grant_id: grant.grant_id.clone(),
                            destination: format!("{}/32", peer_node.ipv4_cgnat),
                            ports: grant.ports.clone(),
                        });
                        if let Some(ipv6) = peer_node.ipv6_ula {
                            packet_rules.push(CompiledPacketRule {
                                grant_id: grant.grant_id.clone(),
                                destination: format!("{ipv6}/128"),
                                ports: grant.ports.clone(),
                            });
                        }
                        if let Some(ref alias) = res.dns_alias {
                            dns_records.push(DnsRecord {
                                fqdn: alias.clone(),
                                ipv4: peer_node.ipv4_cgnat,
                                ipv6: peer_node.ipv6_ula,
                            });
                        }
                    }
                } else if res.kind == PrivateResourceKind::SubnetCidr {
                    packet_rules.push(CompiledPacketRule {
                        grant_id: grant.grant_id.clone(),
                        destination: res.target.clone(),
                        ports: grant.ports.clone(),
                    });
                }
            }
        }
    }

    let mut peers: Vec<MeshNodeConfig> = allowed_peer_ids
        .into_iter()
        .filter_map(|pid| mesh.nodes.get(&pid).cloned())
        .map(|mut peer| {
            peer.advertised_subnets = mesh
                .approved_subnets
                .get(&peer.device_id)
                .cloned()
                .unwrap_or_default();
            peer
        })
        .collect();
    peers.sort_by_key(|p| p.device_id.as_uuid());
    for p in &peers {
        dns_records.push(DnsRecord {
            fqdn: format!("{}.mesh.internal", p.magic_dns_label),
            ipv4: p.ipv4_cgnat,
            ipv6: p.ipv6_ula,
        });
    }

    Ok(NetworkMapPayload {
        self_node,
        peers,
        dns_records,
        packet_rules,
        ingress_rules: Vec::new(),
        compiled_at: now,
    })
}

async fn compile_postgres_network_map(
    store: &DeviceStore,
    pool: &sqlx::PgPool,
    device_id: DeviceId,
    now: chrono::DateTime<Utc>,
) -> Result<NetworkMapPayload, ApiError> {
    let device_tenant: uuid::Uuid =
        sqlx::query_scalar("SELECT tenant_id FROM devices WHERE id = $1")
            .bind(device_id.as_uuid())
            .fetch_optional(pool)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| ApiError::NotFound(format!("device {device_id} not found")))?;
    let nodes: Vec<sqlx::types::Json<MeshNodeConfig>> = sqlx::query_scalar(
        "SELECT m.config FROM mesh_nodes m JOIN devices d ON d.id = m.device_id WHERE d.enrollment = $1 AND m.tenant_id = $2",
    )
    .bind(crate::serialize_enum(&zorva_core::EnrollmentState::Enrolled)?)
    .bind(device_tenant)
    .fetch_all(pool)
    .await
    .map_err(|_| ApiError::Internal)?;
    let mesh = MemoryMeshState {
        nodes: nodes
            .into_iter()
            .map(|node| (node.device_id, node.0))
            .collect(),
        resources: postgres_resources_for_tenant(pool, device_tenant)
            .await?
            .into_iter()
            .map(|resource| (resource.resource_id.clone(), resource))
            .collect(),
        grants: postgres_grants_for_tenant(pool, device_tenant)
            .await?
            .into_iter()
            .map(|grant| (grant.grant_id.clone(), grant))
            .collect(),
        ..MemoryMeshState::default()
    };
    let inbound = inbound_grants(&mesh, device_id, now);
    let mut scoring_devices = vec![device_id.as_uuid()];
    if !inbound.is_empty() {
        scoring_devices.extend(
            mesh.nodes
                .keys()
                .filter(|id| **id != device_id)
                .map(|id| id.as_uuid()),
        );
    }
    let scoring = postgres_mesh_scoring(pool, &scoring_devices).await?;
    let (status, source_groups, excepted) =
        postgres_posture(store, device_id, now, &scoring).await?;
    let mut payload =
        compile_network_map(&mesh, device_id, &status, &source_groups, &excepted, now)?;
    if !inbound.is_empty() {
        for node in mesh
            .nodes
            .values()
            .filter(|node| node.device_id != device_id)
        {
            let (status, groups, excepted) =
                postgres_posture(store, node.device_id, now, &scoring).await?;
            add_ingress(
                &mut payload,
                node,
                &inbound,
                &status,
                &groups,
                &excepted,
                now,
            );
        }
    }
    Ok(payload)
}

struct PostgresMeshScoring {
    catalogs: HashMap<DeviceId, BTreeMap<CheckId, zorva_core::CheckDefinition>>,
    status_times: crate::checks_store::StatusTimes,
}

async fn postgres_mesh_scoring(
    pool: &sqlx::PgPool,
    devices: &[uuid::Uuid],
) -> Result<PostgresMeshScoring, ApiError> {
    let rows: Vec<(
        uuid::Uuid,
        sqlx::types::Json<Vec<zorva_core::CheckDefinition>>,
    )> = sqlx::query_as(
        "SELECT device_id, definitions FROM device_check_catalogs WHERE device_id = ANY($1)",
    )
    .bind(devices)
    .fetch_all(pool)
    .await
    .map_err(|_| ApiError::Internal)?;
    let catalogs = rows
        .into_iter()
        .map(|(id, definitions)| {
            (
                DeviceId::from_uuid(id),
                definitions
                    .0
                    .into_iter()
                    .map(|definition| (definition.id.clone(), definition))
                    .collect(),
            )
        })
        .collect();
    Ok(PostgresMeshScoring {
        catalogs,
        status_times: crate::checks_store::postgres_status_times_for_devices(pool, devices).await?,
    })
}

async fn postgres_posture(
    store: &DeviceStore,
    device_id: DeviceId,
    now: chrono::DateTime<Utc>,
    scoring: &PostgresMeshScoring,
) -> Result<Posture, ApiError> {
    let mut device = crate::raw_device(store, device_id).await?;
    crate::project_check_freshness(store, &mut device).await?;
    let groups = fleet::list_groups_for_device(store, device_id).await?;
    let excepted: BTreeSet<CheckId> =
        crate::exceptions::active_excepted_map_for_device(store, device_id, now)
            .await?
            .into_keys()
            .collect();
    if device.status.check_results_complete == Some(true) {
        let empty_catalog = BTreeMap::new();
        let catalog = scoring.catalogs.get(&device_id).unwrap_or(&empty_catalog);
        let (state, _) = crate::checks_store::score_device_results(
            (device_id, device.platform),
            &device.status.check_results,
            &scoring.status_times,
            catalog,
            &excepted,
            device.status.last_seen,
            now,
        );
        device.status.state = state;
        device.status.compliant = state == zorva_core::DeviceState::Compliant;
    }
    let source_groups = groups
        .into_iter()
        .flat_map(|group| [group.group_id, group.name].into_iter().chain(group.tags))
        .collect();
    Ok((device.status, source_groups, excepted))
}

/// Lists all registered mesh nodes (admin-only).
#[utoipa::path(get, path = "/api/v1/mesh/nodes", security(("admin_session" = [])),
    responses((status = 200, description = "Registered mesh nodes", body = [MeshNodeConfigSchema]),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn list_mesh_nodes(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<MeshNodeConfig>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(Json(
                guard
                    .mesh
                    .nodes
                    .iter()
                    .filter(|(id, _)| guard.tenancy.device_tenant(**id) == tenant.tenant_id)
                    .map(|(_, node)| node.clone())
                    .collect(),
            ))
        }
        DeviceStore::Postgres(pool) => {
            let rows: Vec<sqlx::types::Json<MeshNodeConfig>> = sqlx::query_scalar(
                "SELECT config FROM mesh_nodes WHERE tenant_id = $1 ORDER BY magic_dns_label",
            )
            .bind(tenant.tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            Ok(Json(rows.into_iter().map(|row| row.0).collect()))
        }
    }
}

/// Approves advertised subnet router CIDRs for a mesh node (admin-only).
#[utoipa::path(post, path = "/api/v1/mesh/nodes/{id}/approve-routes", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Device UUID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = ApproveSubnetsRequestSchema,
    responses((status = 200, description = "Updated node; supported only with in-memory storage", body = MeshNodeConfigSchema),
              (status = 400, description = "Invalid device UUID or subnet CIDR"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "Node not found, or PostgreSQL storage in use")))]
pub(crate) async fn approve_mesh_subnets(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Path(raw_id): Path<String>,
    Json(req): Json<ApproveSubnetsRequest>,
) -> Result<Json<MeshNodeConfig>, ApiError> {
    let device_id = parse_device_id(&raw_id)?;
    for subnet in &req.subnets {
        zorva_core::parse_mesh_cidr(subnet).map_err(|err| ApiError::BadRequest(err.to_string()))?;
    }
    let updated = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            guard
                .mesh
                .approved_subnets
                .insert(device_id, req.subnets.clone());
            let node =
                guard.mesh.nodes.get_mut(&device_id).ok_or_else(|| {
                    ApiError::NotFound(format!("mesh node {device_id} not found"))
                })?;
            node.advertised_subnets = req.subnets;
            node.clone()
        }
        DeviceStore::Postgres(_) => {
            return Err(ApiError::NotFound(
                "mesh postgres backing pending".to_owned(),
            ));
        }
    };
    fleet::record_fleet_audit(
        &state.store,
        Some(device_id),
        "mesh_subnets",
        &session.user.email,
        &format!(
            "approved subnets {:?} for node {device_id}",
            updated.advertised_subnets
        ),
    )
    .await;
    Ok(Json(updated))
}

async fn postgres_resources_for_tenant(
    pool: &sqlx::PgPool,
    tenant_id: uuid::Uuid,
) -> Result<Vec<PrivateResource>, ApiError> {
    let rows: Vec<sqlx::types::Json<PrivateResource>> = sqlx::query_scalar(
        "SELECT jsonb_build_object('resource_id', resource_id, 'name', name, 'kind', kind, 'target', target, 'dns_alias', dns_alias) FROM private_resources WHERE tenant_id = $1 ORDER BY resource_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(rows.into_iter().map(|row| row.0).collect())
}

async fn postgres_grants_for_tenant(
    pool: &sqlx::PgPool,
    tenant_id: uuid::Uuid,
) -> Result<Vec<AccessGrant>, ApiError> {
    let rows: Vec<sqlx::types::Json<AccessGrant>> = sqlx::query_scalar(
        "SELECT definition FROM access_grants WHERE tenant_id = $1 ORDER BY grant_id",
    )
    .bind(tenant_id)
    .fetch_all(pool)
    .await
    .map_err(|_| ApiError::Internal)?;
    Ok(rows.into_iter().map(|row| row.0).collect())
}

/// Lists private resources (admin-only).
#[utoipa::path(get, path = "/api/v1/mesh/resources", security(("admin_session" = [])),
    responses((status = 200, description = "Private resources", body = [PrivateResourceSchema]),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn list_resources(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<PrivateResource>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(Json(
                guard
                    .mesh
                    .resources
                    .iter()
                    .filter(|(rid, _)| guard.tenancy.mesh_resource_tenant(rid) == tenant.tenant_id)
                    .map(|(_, res)| res.clone())
                    .collect(),
            ))
        }
        DeviceStore::Postgres(pool) => Ok(Json(
            postgres_resources_for_tenant(pool, tenant.tenant_id).await?,
        )),
    }
}

/// Creates or updates a private resource (admin-only).
#[utoipa::path(post, path = "/api/v1/mesh/resources", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = PrivateResourceSchema,
    responses((status = 201, description = "Resource created or updated", body = PrivateResourceSchema),
              (status = 400, description = "Invalid resource"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn upsert_resource(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Json(res): Json<PrivateResource>,
) -> Result<(StatusCode, Json<PrivateResource>), ApiError> {
    if res.resource_id.trim().is_empty() || res.name.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "resource_id and name must not be empty".to_owned(),
        ));
    }
    if res.kind == PrivateResourceKind::Node
        && let Ok(target_uuid) = uuid::Uuid::parse_str(res.target.trim())
        && let Some(owner) =
            crate::tenancy::resolve_device_tenant(&state.store, DeviceId::from_uuid(target_uuid))
                .await?
        && owner != tenant.tenant_id
    {
        return Err(crate::tenancy::cross_tenant_forbidden());
    }
    if res.kind == PrivateResourceKind::SubnetCidr {
        zorva_core::parse_mesh_cidr(&res.target)
            .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    }
    if let DeviceStore::Memory(mem) = &state.store {
        let mut guard = mem.write().await;
        if guard.mesh.resources.contains_key(&res.resource_id)
            && guard.tenancy.mesh_resource_tenant(&res.resource_id) != tenant.tenant_id
        {
            return Err(crate::tenancy::cross_tenant_forbidden());
        }
        guard
            .tenancy
            .mesh_resource_tenants
            .insert(res.resource_id.clone(), tenant.tenant_id);
        guard
            .mesh
            .resources
            .insert(res.resource_id.clone(), res.clone());
    } else if let DeviceStore::Postgres(pool) = &state.store {
        let kind = match res.kind {
            PrivateResourceKind::Node => "node",
            PrivateResourceKind::SubnetCidr => "subnet_cidr",
            PrivateResourceKind::DnsAlias => "dns_alias",
        };
        let result = sqlx::query(
            "INSERT INTO private_resources (resource_id, tenant_id, name, kind, target, dns_alias)
            VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (resource_id) DO UPDATE SET
            name = EXCLUDED.name, kind = EXCLUDED.kind, target = EXCLUDED.target, dns_alias = EXCLUDED.dns_alias
            WHERE private_resources.tenant_id = EXCLUDED.tenant_id",
        )
        .bind(&res.resource_id)
        .bind(tenant.tenant_id)
        .bind(&res.name)
        .bind(kind)
        .bind(&res.target)
        .bind(&res.dns_alias)
        .execute(pool)
        .await
        .map_err(|_| ApiError::Internal)?;
        if result.rows_affected() == 0 {
            return Err(crate::tenancy::cross_tenant_forbidden());
        }
    }
    fleet::record_fleet_audit(
        &state.store,
        None,
        "mesh_resource",
        &session.user.email,
        &format!("upserted private resource {}", res.name),
    )
    .await;
    Ok((StatusCode::CREATED, Json(res)))
}

/// Deletes a private resource (admin-only).
#[utoipa::path(delete, path = "/api/v1/mesh/resources/{id}", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Resource ID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses((status = 204, description = "Resource deleted"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "Resource not found"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn delete_resource(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if let DeviceStore::Memory(mem) = &state.store {
        let mut guard = mem.write().await;
        if !guard.mesh.resources.contains_key(&id) {
            return Err(ApiError::NotFound(format!("resource {id} not found")));
        }
        if guard.tenancy.mesh_resource_tenant(&id) != tenant.tenant_id {
            return Err(crate::tenancy::cross_tenant_forbidden());
        }
        guard.mesh.resources.remove(&id);
        guard.tenancy.mesh_resource_tenants.remove(&id);
    } else if let DeviceStore::Postgres(pool) = &state.store {
        let deleted =
            sqlx::query("DELETE FROM private_resources WHERE resource_id = $1 AND tenant_id = $2")
                .bind(&id)
                .bind(tenant.tenant_id)
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
        if deleted.rows_affected() == 0 {
            return Err(ApiError::NotFound(format!("resource {id} not found")));
        }
    }
    fleet::record_fleet_audit(
        &state.store,
        None,
        "mesh_resource",
        &session.user.email,
        &format!("deleted private resource {id}"),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Lists posture-gated access grants (admin-only).
#[utoipa::path(get, path = "/api/v1/mesh/grants", security(("admin_session" = [])),
    responses((status = 200, description = "Access grants", body = [AccessGrantSchema]),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn list_grants(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<AccessGrant>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(Json(
                guard
                    .mesh
                    .grants
                    .iter()
                    .filter(|(gid, _)| guard.tenancy.mesh_grant_tenant(gid) == tenant.tenant_id)
                    .map(|(_, g)| g.clone())
                    .collect(),
            ))
        }
        DeviceStore::Postgres(pool) => Ok(Json(
            postgres_grants_for_tenant(pool, tenant.tenant_id).await?,
        )),
    }
}

/// Creates or updates a posture-gated access grant (admin-only).
#[utoipa::path(post, path = "/api/v1/mesh/grants", security(("admin_session" = [])),
    params(("x-csrf-token" = String, Header, description = "Session CSRF token")),
    request_body = AccessGrantSchema,
    responses((status = 201, description = "Grant created or updated", body = AccessGrantSchema),
              (status = 400, description = "Invalid grant"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn upsert_grant(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Json(grant): Json<AccessGrant>,
) -> Result<(StatusCode, Json<AccessGrant>), ApiError> {
    grant
        .validate()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    for res_id in &grant.destination_resources {
        if let Some(owner) =
            crate::tenancy::resolve_mesh_resource_tenant(&state.store, res_id).await?
            && owner != tenant.tenant_id
        {
            return Err(crate::tenancy::cross_tenant_forbidden());
        }
    }
    if let DeviceStore::Memory(mem) = &state.store {
        let mut guard = mem.write().await;
        if guard.mesh.grants.contains_key(&grant.grant_id)
            && guard.tenancy.mesh_grant_tenant(&grant.grant_id) != tenant.tenant_id
        {
            return Err(crate::tenancy::cross_tenant_forbidden());
        }
        guard
            .tenancy
            .mesh_grant_tenants
            .insert(grant.grant_id.clone(), tenant.tenant_id);
        guard
            .mesh
            .grants
            .insert(grant.grant_id.clone(), grant.clone());
    } else if let DeviceStore::Postgres(pool) = &state.store {
        let result = sqlx::query(
            "INSERT INTO access_grants (grant_id, tenant_id, name, definition, expires_at)
            VALUES ($1, $2, $3, $4, $5) ON CONFLICT (grant_id) DO UPDATE SET
            name = EXCLUDED.name, definition = EXCLUDED.definition, expires_at = EXCLUDED.expires_at
            WHERE access_grants.tenant_id = EXCLUDED.tenant_id",
        )
        .bind(&grant.grant_id)
        .bind(tenant.tenant_id)
        .bind(&grant.name)
        .bind(sqlx::types::Json(&grant))
        .bind(grant.expires_at)
        .execute(pool)
        .await
        .map_err(|_| ApiError::Internal)?;
        if result.rows_affected() == 0 {
            return Err(crate::tenancy::cross_tenant_forbidden());
        }
    }
    fleet::record_fleet_audit(
        &state.store,
        None,
        "mesh_grant",
        &session.user.email,
        &format!("upserted access grant {}", grant.name),
    )
    .await;
    Ok((StatusCode::CREATED, Json(grant)))
}

/// Deletes a posture-gated access grant (admin-only).
#[utoipa::path(delete, path = "/api/v1/mesh/grants/{id}", security(("admin_session" = [])),
    params(("id" = String, Path, description = "Grant ID"),
           ("x-csrf-token" = String, Header, description = "Session CSRF token")),
    responses((status = 204, description = "Grant deleted"),
              (status = 401, description = "Missing administrator session"),
              (status = 403, description = "Insufficient role or invalid CSRF token"),
              (status = 404, description = "Grant not found"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn delete_grant(
    State(state): State<AppState>,
    Extension(session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if let DeviceStore::Memory(mem) = &state.store {
        let mut guard = mem.write().await;
        if !guard.mesh.grants.contains_key(&id) {
            return Err(ApiError::NotFound(format!("grant {id} not found")));
        }
        if guard.tenancy.mesh_grant_tenant(&id) != tenant.tenant_id {
            return Err(crate::tenancy::cross_tenant_forbidden());
        }
        guard.mesh.grants.remove(&id);
        guard.tenancy.mesh_grant_tenants.remove(&id);
    } else if let DeviceStore::Postgres(pool) = &state.store {
        let deleted =
            sqlx::query("DELETE FROM access_grants WHERE grant_id = $1 AND tenant_id = $2")
                .bind(&id)
                .bind(tenant.tenant_id)
                .execute(pool)
                .await
                .map_err(|_| ApiError::Internal)?;
        if deleted.rows_affected() == 0 {
            return Err(ApiError::NotFound(format!("grant {id} not found")));
        }
    }
    fleet::record_fleet_audit(
        &state.store,
        None,
        "mesh_grant",
        &session.user.email,
        &format!("deleted access grant {id}"),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Issues a mailbox credential for the enrolled device's registered mesh key.
#[utoipa::path(post, path = "/api/v1/mesh/relay-ticket/{id}", security(("device_certificate" = [])),
    params(("id" = String, Path, description = "Device UUID")),
    responses((status = 200, description = "Short-lived relay ticket; Cache-Control is no-store", body = RelayTicketSchema,
               headers(("Cache-Control" = String, description = "no-store"))),
              (status = 400, description = "Invalid device UUID"),
              (status = 401, description = "Missing or unrecognized device certificate"),
              (status = 403, description = "Certificate or device is revoked, expired, or belongs to another device"),
              (status = 404, description = "Relay disabled or mesh node not found"),
              (status = 500, description = "Store or signing failure")))]
pub(crate) async fn issue_relay_ticket(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<TlsPeer>>>,
    Path(id): Path<String>,
) -> Result<
    (
        [(axum::http::HeaderName, &'static str); 1],
        Json<zorva_core::relay::RelayTicket>,
    ),
    ApiError,
> {
    let device = parse_device_id(&id)?;
    require_device_tls_identity(&state.store, device, peer).await?;
    let signer = state
        .relay_signer
        .as_ref()
        .ok_or_else(|| ApiError::NotFound("mesh relay is disabled".to_owned()))?;
    let key: Option<String> = match &state.store {
        DeviceStore::Memory(mem) => mem
            .read()
            .await
            .mesh
            .nodes
            .get(&device)
            .map(|node| node.wireguard_pubkey.clone()),
        DeviceStore::Postgres(pool) => {
            sqlx::query_scalar("SELECT wireguard_pubkey FROM mesh_nodes WHERE device_id = $1")
                .bind(device.as_uuid())
                .fetch_optional(pool)
                .await
                .map_err(|_| ApiError::Internal)?
        }
    };
    let key = key.ok_or_else(|| ApiError::NotFound(format!("mesh node {device} not found")))?;
    let ticket = signer
        .issue(&key, Utc::now().timestamp())
        .ok_or(ApiError::Internal)?;
    Ok((
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(ticket),
    ))
}

/// Issues a short-lived internal TLS certificate for an authorized `MagicDNS` FQDN (`POST /api/v1/mesh/certs`).
///
/// # Errors
///
/// Returns [`ApiError::Forbidden`] if the device is not authorized for `req.fqdn`.
#[utoipa::path(post, path = "/api/v1/mesh/certs", security(("device_certificate" = [])),
    request_body = MeshCertRequestSchema,
    responses((status = 201, description = "Issued mesh certificate", body = MeshCertResponseSchema),
              (status = 400, description = "Invalid certificate request"),
              (status = 401, description = "Missing or unrecognized device certificate"),
              (status = 403, description = "Device is not authorized for the certificate or its identity is invalid"),
              (status = 404, description = "Mesh node not found"),
              (status = 500, description = "Store or signing failure")))]
pub(crate) async fn issue_mesh_cert(
    State(state): State<AppState>,
    peer: Option<Extension<ConnectInfo<TlsPeer>>>,
    Json(req): Json<MeshCertRequest>,
) -> Result<(StatusCode, Json<MeshCertResponse>), ApiError> {
    require_device_tls_identity(&state.store, req.device_id, peer).await?;
    let fqdn = req.fqdn.trim().to_ascii_lowercase();
    if fqdn.is_empty() || !fqdn.ends_with(".mesh.internal") {
        return Err(ApiError::BadRequest(
            "fqdn must end with .mesh.internal".to_owned(),
        ));
    }
    let response = match &state.store {
        DeviceStore::Memory(mem) => {
            let mut guard = mem.write().await;
            let node = guard.mesh.nodes.get(&req.device_id).ok_or_else(|| {
                ApiError::NotFound(format!("mesh node {} not found", req.device_id))
            })?;
            let (_, response) =
                sign_mesh_cert(&state.device_ca, &req, &fqdn, &node.magic_dns_label)?;
            guard.mesh.certs.push(response.clone());
            response
        }
        DeviceStore::Postgres(pool) => {
            let mut tx = pool.begin().await.map_err(|_| ApiError::Internal)?;
            let label: String = sqlx::query_scalar(
                "SELECT magic_dns_label FROM mesh_nodes WHERE device_id = $1 FOR SHARE",
            )
            .bind(req.device_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?
            .ok_or_else(|| ApiError::NotFound(format!("mesh node {} not found", req.device_id)))?;
            let (cert_id, response) = sign_mesh_cert(&state.device_ca, &req, &fqdn, &label)?;
            sqlx::query(
                "INSERT INTO mesh_certificates (cert_id, tenant_id, device_id, expires_at, certificate)
                 VALUES ($1, COALESCE((SELECT tenant_id FROM devices WHERE id = $2), $5), $2, $3, $4)",
            )
            .bind(cert_id)
            .bind(req.device_id.as_uuid())
            .bind(response.expires_at)
            .bind(sqlx::types::Json(&response))
            .bind(crate::tenancy::DEFAULT_TENANT_ID)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::Internal)?;
            tx.commit().await.map_err(|_| ApiError::Internal)?;
            response
        }
    };
    fleet::record_fleet_audit(
        &state.store,
        Some(req.device_id),
        "mesh_cert",
        &req.device_id.to_string(),
        &format!("issued short-lived internal TLS cert for {fqdn}"),
    )
    .await;
    Ok((StatusCode::CREATED, Json(response)))
}

fn sign_mesh_cert(
    ca: &zorva_core::DeviceCa,
    request: &MeshCertRequest,
    fqdn: &str,
    label: &str,
) -> Result<(uuid::Uuid, MeshCertResponse), ApiError> {
    if fqdn != format!("{label}.mesh.internal") {
        return Err(ApiError::Forbidden(format!(
            "device {} is not authorized for certificate FQDN '{fqdn}'",
            request.device_id
        )));
    }
    let (cert_pem, expires_at) = ca
        .issue_dns_server_cert_b64(
            fqdn,
            &request.public_key_b64,
            request.ttl_hours.unwrap_or(24),
        )
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let cert_id = uuid::Uuid::new_v4();
    Ok((
        cert_id,
        MeshCertResponse {
            cert_id: cert_id.to_string(),
            device_id: request.device_id,
            fqdn: fqdn.to_owned(),
            cert_pem,
            ca_pem: ca.ca_cert_pem().to_owned(),
            expires_at,
        },
    ))
}

/// Lists issued short-lived internal TLS certificates (admin-only).
#[utoipa::path(get, path = "/api/v1/mesh/certs", security(("admin_session" = [])),
    responses((status = 200, description = "Issued mesh certificates", body = [MeshCertResponseSchema]),
              (status = 401, description = "Missing administrator session"),
              (status = 500, description = "Store failure")))]
pub(crate) async fn list_mesh_certs(
    State(state): State<AppState>,
    Extension(_session): Extension<AdminSessionInfo>,
    Extension(tenant): Extension<crate::tenancy::TenantContext>,
) -> Result<Json<Vec<MeshCertResponse>>, ApiError> {
    match &state.store {
        DeviceStore::Memory(mem) => {
            let guard = mem.read().await;
            Ok(Json(
                guard
                    .mesh
                    .certs
                    .iter()
                    .filter(|cert| guard.tenancy.device_tenant(cert.device_id) == tenant.tenant_id)
                    .cloned()
                    .collect(),
            ))
        }
        DeviceStore::Postgres(pool) => {
            let rows: Vec<sqlx::types::Json<MeshCertResponse>> = sqlx::query_scalar(
                "SELECT certificate FROM mesh_certificates WHERE tenant_id = $1 ORDER BY expires_at, cert_id",
            )
            .bind(tenant.tenant_id)
            .fetch_all(pool)
            .await
            .map_err(|_| ApiError::Internal)?;
            Ok(Json(rows.into_iter().map(|row| row.0).collect()))
        }
    }
}

fn sanitize_dns_label(hostname: &str) -> String {
    let cleaned: String = hostname
        .chars()
        .filter_map(|c| {
            let lc = c.to_ascii_lowercase();
            if lc.is_ascii_alphanumeric() || lc == '-' {
                Some(lc)
            } else {
                None
            }
        })
        .take(63)
        .collect();
    if cleaned.is_empty() {
        "node".to_owned()
    } else {
        cleaned.trim_matches('-').to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use axum::{
        body::Body,
        http::{Request, header},
    };
    use tower::ServiceExt;
    use zorva_core::{
        AdminRole, CheckMode, CheckResult, CheckStatus, DeviceState, EnforcementOutcome,
        PolicyKeyRing, PosturePredicate, RequiredMeshState, verify_network_map,
    };

    fn fixture_mesh_key(first: bool) -> String {
        if first {
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        } else {
            "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
        }
        .to_owned()
    }

    #[tokio::test]
    async fn mesh_posture_recalculates_aging_checks_and_expired_exceptions() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let id = DeviceId::new();
        crate::tests::register_test_device(&app, id, "posture-aging").await;
        let DeviceStore::Memory(mem) = &state.store else {
            panic!("memory store required")
        };
        let now = Utc::now();
        let check_id = CheckId::parse("disk.root_encrypted").unwrap();
        let mut guard = mem.write().await;
        let device = guard.devices.get_mut(&id).unwrap();
        device.record.spec.checks = vec![zorva_core::ResolvedCheck {
            check_id: check_id.clone(),
            mode: CheckMode::Report,
            params: BTreeMap::new(),
            auto_confirm: false,
            confirmed: false,
            opt_in_fix: false,
            settings_key: None,
            excepted_until: None,
        }];
        device.record.status.check_policy_fingerprint =
            Some(zorva_core::check_policy_fingerprint(&device.record.spec.checks).unwrap());
        device.record.status.check_results_complete = Some(true);
        device.record.status.state = DeviceState::Compliant;
        device.record.status.compliant = true;
        device.record.status.last_seen = now;
        device.record.status.check_results = vec![CheckResult {
            check_id: check_id.clone(),
            status: CheckStatus::Unknown,
            mode: CheckMode::Report,
            enforcement: EnforcementOutcome::NotAttempted,
            summary: "unavailable".to_owned(),
            details: None,
            remediation_hint: None,
            evaluated_at: now,
            duration_ms: 0,
        }];
        guard.checks.status_since.insert(
            (id, check_id.clone()),
            (
                CheckStatus::Unknown,
                CheckMode::Report,
                now - chrono::Duration::hours(25),
            ),
        );
        let (status, _, _) = memory_posture(&guard, id, now).unwrap();
        assert_eq!(status.state, DeviceState::AtRisk);
        assert!(!status.compliant);
        guard
            .devices
            .get_mut(&id)
            .unwrap()
            .record
            .status
            .check_results[0]
            .status = CheckStatus::Fail;
        guard.exceptions.exceptions.insert(
            "temporary".to_owned(),
            zorva_core::CheckException {
                exception_id: "temporary".to_owned(),
                check_id,
                scope_kind: zorva_core::ExceptionScope::Fleet,
                scope_target_id: None,
                reason: "temporary".to_owned(),
                created_by: "test".to_owned(),
                created_at: now - chrono::Duration::hours(1),
                expires_at: now + chrono::Duration::minutes(1),
            },
        );
        assert_eq!(
            memory_posture(&guard, id, now).unwrap().0.state,
            DeviceState::Compliant
        );
        let expired = memory_posture(&guard, id, now + chrono::Duration::minutes(2))
            .unwrap()
            .0;
        assert_ne!(expired.state, DeviceState::Compliant);
        assert!(!expired.compliant);
    }

    #[test]
    fn mesh_reserves_literal_management_address_without_reassigning_nodes() {
        let request = MeshRegisterRequest {
            device_id: DeviceId::new(),
            wireguard_pubkey: fixture_mesh_key(true),
            endpoints: Vec::new(),
            advertised_subnets: Vec::new(),
            magic_dns_label: Some("device".to_owned()),
        };
        let (first_v4, first_v6) = allocate_overlay_ips(0);
        assert_eq!(
            literal_management_address("https://100.64.0.1:8443"),
            Some(first_v4.into())
        );
        assert_eq!(
            literal_management_address("https://[fd7a::1]"),
            Some(first_v6.into())
        );
        assert_eq!(
            literal_management_address("https://management.example"),
            None
        );
        let original = build_mesh_node(
            request.clone(),
            "device",
            std::iter::empty(),
            std::iter::empty(),
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(original.ipv4_cgnat, first_v4);
        let by_v4 = build_mesh_node(
            request.clone(),
            "device",
            std::iter::empty(),
            std::iter::empty(),
            &HashSet::from([first_v4.into()]),
        )
        .unwrap();
        assert_ne!(by_v4.ipv4_cgnat, first_v4);
        let by_v6 = build_mesh_node(
            request.clone(),
            "device",
            std::iter::empty(),
            std::iter::empty(),
            &HashSet::from([first_v6.into()]),
        )
        .unwrap();
        assert_ne!(by_v6.ipv6_ula, Some(first_v6));
        let (second_v4, _) = allocate_overlay_ips(1);
        let by_multiple = build_mesh_node(
            request.clone(),
            "device",
            std::iter::empty(),
            std::iter::empty(),
            &HashSet::from([first_v6.into(), second_v4.into()]),
        )
        .unwrap();
        assert_eq!(by_multiple.ipv4_cgnat, allocate_overlay_ips(2).0);
        let error = build_mesh_node(
            request.clone(),
            "device",
            std::iter::once(&original),
            std::iter::empty(),
            &HashSet::from([first_v4.into()]),
        )
        .unwrap_err();
        assert!(matches!(error, ApiError::BadRequest(detail) if detail.contains("conflicts")));
        let unchanged = build_mesh_node(
            request,
            "device",
            std::iter::once(&original),
            std::iter::empty(),
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(unchanged.ipv4_cgnat, original.ipv4_cgnat);
        assert_eq!(unchanged.ipv6_ula, original.ipv6_ula);
    }

    #[test]
    fn registration_preserves_a_legacy_boundary_address() {
        let id = DeviceId::new();
        let old = MeshNodeConfig {
            device_id: id,
            ipv4_cgnat: "100.64.1.1".parse().unwrap(),
            ipv6_ula: Some("fd7a::100".parse().unwrap()),
            wireguard_pubkey: fixture_mesh_key(true),
            endpoints: Vec::new(),
            advertised_subnets: Vec::new(),
            magic_dns_label: "device".to_owned(),
        };
        let request = MeshRegisterRequest {
            device_id: id,
            wireguard_pubkey: fixture_mesh_key(true),
            endpoints: Vec::new(),
            advertised_subnets: Vec::new(),
            magic_dns_label: Some("device".to_owned()),
        };
        let updated = build_mesh_node(
            request,
            "device",
            std::iter::once(&old),
            std::iter::empty(),
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(updated.ipv4_cgnat, old.ipv4_cgnat);
        assert_eq!(updated.ipv6_ula, old.ipv6_ula);
    }

    async fn assert_management_reservation_in_store(mut state: AppState) {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let app = build_router(state.clone(), &[]);
        let first = DeviceId::new();
        let second = DeviceId::new();
        let first_peer = crate::tests::register_test_device(&app, first, "first").await;
        let second_peer = crate::tests::register_test_device(&app, second, "second").await;
        // Use per-device fixtures so other PostgreSQL tests can register their own keys.
        let request = |id: DeviceId, label: &str| MeshRegisterRequest {
            device_id: id,
            wireguard_pubkey: STANDARD.encode(id.as_uuid().as_bytes().repeat(2)),
            endpoints: Vec::new(),
            advertised_subnets: Vec::new(),
            magic_dns_label: Some(format!("{label}-{id}")),
        };
        let mut config = crate::PublicEnrollConfig {
            bind_addr: "127.0.0.1:8443".parse().unwrap(),
            origin: "https://enroll.example".to_owned(),
            server_public_key_b64: fixture_mesh_key(true),
            endpoint: "127.0.0.1:51820".to_owned(),
            private_management_url: "https://100.64.0.1".to_owned(),
            private_management_ips: Vec::new(),
            wireguard_interface: None,
            tls_files: None,
        };
        state.set_public_enroll(std::sync::Arc::new(config.clone()));
        let Json(original) = register_mesh_node(
            State(state.clone()),
            Some(Extension(first_peer.clone())),
            Json(request(first, "first")),
        )
        .await
        .unwrap();
        assert_ne!(original.ipv4_cgnat, allocate_overlay_ips(0).0);
        config.private_management_url = "https://management.example".to_owned();
        config.private_management_ips = vec![original.ipv4_cgnat.into()];
        state.set_public_enroll(std::sync::Arc::new(config));
        let error = register_mesh_node(
            State(state.clone()),
            Some(Extension(first_peer)),
            Json(request(first, "changed")),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, ApiError::BadRequest(detail) if detail.contains("conflicts")));
        let stored = match &state.store {
            DeviceStore::Memory(memory) => {
                memory.read().await.mesh.nodes.get(&first).unwrap().clone()
            }
            DeviceStore::Postgres(pool) => {
                sqlx::query_scalar::<_, sqlx::types::Json<MeshNodeConfig>>(
                    "SELECT config FROM mesh_nodes WHERE device_id = $1",
                )
                .bind(first.as_uuid())
                .fetch_one(pool)
                .await
                .unwrap()
                .0
            }
        };
        assert_eq!(stored, original);
        let Json(next) = register_mesh_node(
            State(state),
            Some(Extension(second_peer)),
            Json(request(second, "second")),
        )
        .await
        .unwrap();
        assert_ne!(next.ipv4_cgnat, original.ipv4_cgnat);
    }

    #[tokio::test]
    async fn memory_registration_reserves_management_address() {
        assert_management_reservation_in_store(AppState::default()).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    async fn postgres_registration_reserves_management_address() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .unwrap();
        assert_management_reservation_in_store(state).await;
    }

    fn tls_peer(id: DeviceId) -> ConnectInfo<TlsPeer> {
        ConnectInfo(TlsPeer {
            fingerprint: Some(id.to_string()),
        })
    }

    #[tokio::test]
    #[ignore = "requires a disposable ZORVA_TEST_DATABASE_URL PostgreSQL database"]
    #[expect(
        clippy::too_many_lines,
        reason = "runs registrations, administration, and posture sync on one database"
    )]
    async fn postgres_mesh_registration_and_posture_gated_access() {
        let url = std::env::var("ZORVA_TEST_DATABASE_URL").expect("test database URL");
        let state = AppState::connect_postgres(&url, None, None, None)
            .await
            .expect("migrated test database");
        let app = build_router(state.clone(), &[]);
        let first = DeviceId::new();
        let second = DeviceId::new();
        let first_label = format!("mesh-{first}");
        let second_label = format!("mesh-{second}");
        let peer = crate::tests::register_test_device(&app, first, &first_label).await;
        crate::tests::register_test_device(&app, second, &second_label).await;
        let DeviceStore::Postgres(pool) = &state.store else {
            panic!("PostgreSQL store required");
        };
        let reserved = HashSet::new();
        let register = |device_id, label: String| {
            register_postgres_node(
                pool,
                MeshRegisterRequest {
                    device_id,
                    wireguard_pubkey: fixture_mesh_key(device_id == first),
                    endpoints: Vec::new(),
                    advertised_subnets: Vec::new(),
                    magic_dns_label: Some(label),
                },
                &reserved,
            )
        };
        let (first_node, second_node) = tokio::try_join!(
            register(first, first_label.clone()),
            register(second, second_label),
        )
        .expect("concurrent registrations");
        assert_ne!(first_node.ipv4_cgnat, second_node.ipv4_cgnat);
        assert_ne!(first_node.ipv6_ula, second_node.ipv6_ula);
        let renamed = register(first, format!("renamed-{first}"))
            .await
            .expect("update");
        assert_eq!(first_node.ipv4_cgnat, renamed.ipv4_cgnat);
        assert_eq!(first_node.ipv6_ula, renamed.ipv6_ula);

        let now = Utc::now();
        let session = AdminSessionInfo {
            user: zorva_core::AdminUser {
                id: uuid::Uuid::new_v4(),
                email: "owner@example.test".to_owned(),
                display_name: "Owner".to_owned(),
                role: AdminRole::Owner,
                created_at: now,
            },
            csrf_token: String::new(),
            expires_at: now + chrono::Duration::minutes(5),
        };
        let Json(nodes) = list_mesh_nodes(
            State(state.clone()),
            Extension(session.clone()),
            Extension(crate::tenancy::TenantContext::default()),
        )
        .await
        .expect("registered nodes");
        assert!(nodes.contains(&renamed));
        assert!(nodes.contains(&second_node));
        assert_postgres_mesh_certificate(&state, &session, &renamed, &second_node).await;

        let check_id = CheckId::parse("disk.root_encrypted").expect("check id");
        let resource = PrivateResource {
            resource_id: second.to_string(),
            name: "Database".to_owned(),
            kind: PrivateResourceKind::Node,
            target: second.to_string(),
            dns_alias: Some("database.mesh.internal".to_owned()),
        };
        let grant = AccessGrant {
            grant_id: first.to_string(),
            name: "Database access".to_owned(),
            source_groups: Vec::new(),
            destination_resources: vec![resource.resource_id.clone()],
            ports: vec!["tcp:5432".to_owned()],
            posture: PosturePredicate {
                require_checks: vec![check_id],
                ..PosturePredicate::default()
            },
            expires_at: None,
        };
        let (_, Json(saved_resource)) = upsert_resource(
            State(state.clone()),
            Extension(session.clone()),
            Extension(crate::tenancy::TenantContext::default()),
            Json(resource.clone()),
        )
        .await
        .expect("store resource");
        assert_eq!(saved_resource, resource);
        let (_, Json(saved_grant)) = upsert_grant(
            State(state.clone()),
            Extension(session.clone()),
            Extension(crate::tenancy::TenantContext::default()),
            Json(grant.clone()),
        )
        .await
        .expect("store grant");
        assert_eq!(saved_grant, grant);
        assert!(
            postgres_resources_for_tenant(pool, crate::tenancy::DEFAULT_TENANT_ID)
                .await
                .expect("list resources")
                .contains(&resource)
        );
        assert!(
            postgres_grants_for_tenant(pool, crate::tenancy::DEFAULT_TENANT_ID)
                .await
                .expect("list grants")
                .contains(&grant)
        );

        assert_eq!(
            compile_postgres_network_map(&state.store, pool, first, now)
                .await
                .expect("map without posture results")
                .peers,
            []
        );
        for status in [CheckStatus::Pass, CheckStatus::Fail] {
            let mut sync = crate::tests::build_test_sync_req(first, &first_label);
            sync.status.check_results = vec![CheckResult {
                check_id: grant.posture.require_checks[0].clone(),
                status,
                mode: CheckMode::Report,
                enforcement: EnforcementOutcome::NotAttempted,
                summary: "Disk encryption status".to_owned(),
                details: None,
                remediation_hint: None,
                evaluated_at: now,
                duration_ms: 0,
            }];
            crate::tests::assign_test_result_policy(&state, &mut sync).await;
            let response = crate::tests::test_sync(&app, peer.clone(), &sync).await;
            assert_eq!(response.status(), StatusCode::OK);
            let map = compile_postgres_network_map(&state.store, pool, first, now)
                .await
                .expect("map after posture update");
            assert_eq!(
                map.peers.contains(&second_node),
                status == CheckStatus::Pass
            );
            assert_eq!(
                map.packet_rules.len(),
                2 * usize::from(status == CheckStatus::Pass)
            );
            let receiving = compile_postgres_network_map(&state.store, pool, second, now)
                .await
                .expect("receiver map after source posture update");
            assert_eq!(
                receiving.peers.contains(&renamed),
                status == CheckStatus::Pass
            );
            assert_eq!(
                receiving.ingress_rules.len(),
                2 * usize::from(status == CheckStatus::Pass)
            );
            assert_eq!(receiving.packet_rules, []);
            if status == CheckStatus::Pass {
                let original: sqlx::types::Json<zorva_core::DeviceSpec> =
                    sqlx::query_scalar("SELECT spec FROM devices WHERE id = $1")
                        .bind(first.as_uuid())
                        .fetch_one(pool)
                        .await
                        .unwrap();
                let mut changed = original.0.clone();
                changed.checks.push(zorva_core::ResolvedCheck {
                    check_id: CheckId::parse("fixture.new_policy").unwrap(),
                    mode: CheckMode::Report,
                    params: std::collections::BTreeMap::new(),
                    auto_confirm: false,
                    confirmed: false,
                    opt_in_fix: false,
                    settings_key: None,
                    excepted_until: None,
                });
                sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
                    .bind(first.as_uuid())
                    .bind(sqlx::types::Json(&changed))
                    .execute(pool)
                    .await
                    .unwrap();
                let outgoing = compile_postgres_network_map(&state.store, pool, first, now)
                    .await
                    .unwrap();
                let incoming = compile_postgres_network_map(&state.store, pool, second, now)
                    .await
                    .unwrap();
                assert!(!outgoing.peers.contains(&second_node));
                assert!(!incoming.peers.contains(&renamed));
                sqlx::query("UPDATE devices SET spec = $2 WHERE id = $1")
                    .bind(first.as_uuid())
                    .bind(sqlx::types::Json(&original.0))
                    .execute(pool)
                    .await
                    .unwrap();
            }
        }
        let mut sync = crate::tests::build_test_sync_req(first, &first_label);
        sync.status.check_results = vec![CheckResult {
            check_id: grant.posture.require_checks[0].clone(),
            status: CheckStatus::Unknown,
            mode: CheckMode::Report,
            enforcement: EnforcementOutcome::NotAttempted,
            summary: "Unavailable".to_owned(),
            details: None,
            remediation_hint: None,
            evaluated_at: now,
            duration_ms: 0,
        }];
        crate::tests::assign_test_result_policy(&state, &mut sync).await;
        assert_eq!(
            crate::tests::test_sync(&app, peer, &sync).await.status(),
            StatusCode::OK
        );
        sqlx::query("UPDATE check_results SET status_since = $2 WHERE device_id = $1")
            .bind(first.as_uuid())
            .bind(now - chrono::Duration::hours(25))
            .execute(pool)
            .await
            .unwrap();
        let unrelated = postgres_mesh_scoring(pool, &[second.as_uuid()])
            .await
            .unwrap();
        assert!(
            !unrelated
                .status_times
                .keys()
                .any(|(device, _)| *device == first)
        );
        assert!(!unrelated.catalogs.contains_key(&first));
        let scoring = postgres_mesh_scoring(pool, &[first.as_uuid()])
            .await
            .unwrap();
        let (posture, _, _) = postgres_posture(&state.store, first, now, &scoring)
            .await
            .unwrap();
        assert_eq!(posture.state, DeviceState::AtRisk);
        assert!(!posture.compliant);
        delete_grant(
            State(state.clone()),
            Extension(session.clone()),
            Extension(crate::tenancy::TenantContext::default()),
            Path(grant.grant_id),
        )
        .await
        .expect("delete grant");
        delete_resource(
            State(state.clone()),
            Extension(session),
            Extension(crate::tenancy::TenantContext::default()),
            Path(resource.resource_id),
        )
        .await
        .expect("delete resource");
    }

    async fn assert_postgres_mesh_certificate(
        state: &AppState,
        session: &AdminSessionInfo,
        node: &MeshNodeConfig,
        other: &MeshNodeConfig,
    ) {
        let id = node.device_id;
        let key = zorva_core::DeviceIdentityKey::generate(false).expect("device key");
        let client_cert = state
            .device_ca
            .issue_client_cert(
                id,
                &zorva_core::verify_device_csr(&key.sign_csr(id)).expect("CSR"),
                3600,
            )
            .expect("client certificate");
        crate::store_device_cert(&state.store, id, &client_cert, false, None)
            .await
            .expect("store client certificate");
        let peer = Some(Extension(ConnectInfo(TlsPeer {
            fingerprint: Some(client_cert.fingerprint_sha256),
        })));
        let mut relay_state = state.clone();
        let signer = zorva_core::relay::RelayTicketSigner::from_base64(&fixture_mesh_key(true))
            .expect("relay signer");
        relay_state.relay_signer = Some(signer.clone());
        assert!(matches!(
            issue_relay_ticket(
                State(relay_state.clone()),
                peer.clone(),
                Path(other.device_id.to_string())
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        let (_, Json(ticket)) =
            issue_relay_ticket(State(relay_state), peer.clone(), Path(id.to_string()))
                .await
                .expect("relay ticket");
        let now = Utc::now().timestamp();
        assert_eq!(
            signer.verify(&node.wireguard_pubkey, &ticket.token, now),
            Some(ticket.expires_at)
        );
        assert_eq!(
            signer.verify(&other.wireguard_pubkey, &ticket.token, now),
            None
        );

        let request = |label: &str| {
            Json(MeshCertRequest {
                device_id: id,
                fqdn: format!("{label}.mesh.internal"),
                public_key_b64: zorva_core::DeviceIdentityKey::generate(false)
                    .expect("service key")
                    .public_key_b64(),
                ttl_hours: Some(1),
            })
        };
        assert!(matches!(
            issue_mesh_cert(
                State(state.clone()),
                peer.clone(),
                request(&other.magic_dns_label)
            )
            .await,
            Err(ApiError::Forbidden(_))
        ));
        let (code, Json(issued)) =
            issue_mesh_cert(State(state.clone()), peer, request(&node.magic_dns_label))
                .await
                .expect("issue local certificate");
        assert_eq!(code, StatusCode::CREATED);
        assert_eq!(
            issued.fqdn,
            format!("{}.mesh.internal", node.magic_dns_label)
        );
        let Json(certs) = list_mesh_certs(
            State(state.clone()),
            Extension(session.clone()),
            Extension(crate::tenancy::TenantContext::default()),
        )
        .await
        .expect("list issued certificates");
        assert!(certs.contains(&issued));
    }

    #[tokio::test]
    async fn mesh_map_requires_the_target_devices_certificate() {
        let state = AppState::default();
        let device_id = DeviceId::new();
        let other = DeviceId::new();
        add_certificates(&state, &[other]).await;
        let app = build_router(state, &[]);
        let uri = format!("/api/v1/mesh/map/{device_id}");
        for (peer, expected) in [
            (None, StatusCode::UNAUTHORIZED),
            (Some(tls_peer(other)), StatusCode::FORBIDDEN),
        ] {
            let mut request = Request::get(&uri).body(Body::empty()).expect("request");
            if let Some(peer) = peer {
                request.extensions_mut().insert(peer);
            }
            assert_eq!(
                app.clone()
                    .oneshot(request)
                    .await
                    .expect("response")
                    .status(),
                expected
            );
        }
    }

    async fn add_certificates(state: &AppState, devices: &[DeviceId]) {
        let DeviceStore::Memory(mem) = &state.store else {
            panic!("memory store required")
        };
        let mut guard = mem.write().await;
        for &device_id in devices {
            let fingerprint = device_id.to_string();
            guard.certificates.insert(
                fingerprint.clone(),
                crate::StoredDeviceCert {
                    device_id,
                    fingerprint_sha256: fingerprint,
                    not_after: Utc::now() + chrono::Duration::hours(1),
                    revoked_at: None,
                    identity_sha256: None,
                },
            );
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "Tests mesh registration, signed map verification, and RFC-0002 posture revocation"
    )]
    async fn mesh_map_signs_and_revokes_access_when_check_fails() {
        let state = AppState::default();
        let app = build_router(state.clone(), &[]);
        let (cookie, csrf) =
            crate::tests::create_test_admin_session(&state, AdminRole::Owner).await;
        let ws = DeviceId::new();
        let db = DeviceId::new();
        crate::tests::register_test_device(&app, ws, "ws-mesh-01").await;
        crate::tests::register_test_device(&app, db, "db-mesh-01").await;

        add_certificates(&state, &[ws, db]).await;

        // Register both mesh nodes.
        for dev in [ws, db] {
            let reg = MeshRegisterRequest {
                device_id: dev,
                wireguard_pubkey: fixture_mesh_key(dev == ws),
                endpoints: vec!["198.51.100.10:51820".to_owned()],
                advertised_subnets: vec![],
                magic_dns_label: None,
            };
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/mesh/register")
                        .extension(tls_peer(dev))
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&reg).expect("ser")))
                        .expect("req"),
                )
                .await
                .expect("call");
            assert_eq!(resp.status(), StatusCode::OK);
        }

        // Create private resource pointing to db node + posture-gated grant requiring disk.root_encrypted.
        let res = PrivateResource {
            resource_id: "res-db".to_owned(),
            name: "Prod DB".to_owned(),
            kind: PrivateResourceKind::Node,
            target: db.to_string(),
            dns_alias: Some("db.mesh.internal".to_owned()),
        };
        let r_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/mesh/resources")
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&res).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(r_resp.status(), StatusCode::CREATED);

        let disk_id = CheckId::parse("disk.root_encrypted").expect("id");
        let grant = AccessGrant {
            grant_id: "grant-db".to_owned(),
            name: "DB Access".to_owned(),
            source_groups: vec![],
            destination_resources: vec!["res-db".to_owned()],
            ports: vec!["tcp:5432".to_owned()],
            posture: PosturePredicate {
                require_state: Some(RequiredMeshState::Compliant),
                require_checks: vec![disk_id.clone()],
                allow_excepted: false,
                max_result_age_secs: None,
            },
            expires_at: None,
        };
        let g_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/mesh/grants")
                    .header("content-type", "application/json")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .body(Body::from(serde_json::to_vec(&grant).expect("ser")))
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(g_resp.status(), StatusCode::CREATED);

        // Give ws an assigned, passing disk check and a matching snapshot.
        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            let device = guard.devices.get_mut(&ws).unwrap();
            device.record.spec.checks = vec![zorva_core::ResolvedCheck {
                check_id: disk_id.clone(),
                mode: CheckMode::Enforce,
                params: std::collections::BTreeMap::new(),
                auto_confirm: false,
                confirmed: false,
                opt_in_fix: false,
                settings_key: None,
                excepted_until: None,
            }];
            device.record.status.state = DeviceState::Compliant;
            device.record.status.check_results_complete = Some(true);
            device.record.status.check_policy_fingerprint =
                Some(zorva_core::check_policy_fingerprint(&device.record.spec.checks).unwrap());
            device.record.status.check_results = vec![CheckResult {
                check_id: disk_id.clone(),
                status: CheckStatus::Pass,
                mode: CheckMode::Enforce,
                enforcement: EnforcementOutcome::NotAttempted,
                summary: "LUKS2 encrypted".to_owned(),
                details: None,
                remediation_hint: None,
                evaluated_at: Utc::now(),
                duration_ms: 3,
            }];
        }

        // Compliant ws receives db peer + packet rule + valid signature.
        let map_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/mesh/map/{ws}"))
                    .extension(tls_peer(ws))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        assert_eq!(map_resp.status(), StatusCode::OK);
        let signed: SignedNetworkMap = serde_json::from_slice(
            &axum::body::to_bytes(map_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        assert_eq!(signed.payload.peers.len(), 1);
        assert_eq!(signed.payload.packet_rules.len(), 2);

        let keys: Vec<_> = state
            .signing_keys
            .read()
            .await
            .iter()
            .map(|k| k.public_key())
            .collect();
        let keyring = PolicyKeyRing::from_keys(&keys).expect("ring");
        verify_network_map(&keyring, &signed).expect("valid map signature");

        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            let device = guard.devices.get_mut(&ws).unwrap();
            device.record.spec.checks.push(zorva_core::ResolvedCheck {
                check_id: disk_id.clone(),
                mode: CheckMode::Report,
                params: std::collections::BTreeMap::new(),
                auto_confirm: false,
                confirmed: false,
                opt_in_fix: false,
                settings_key: None,
                excepted_until: None,
            });
        }
        let changed = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/mesh/map/{ws}"))
                    .extension(tls_peer(ws))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let changed_map: SignedNetworkMap = serde_json::from_slice(
            &axum::body::to_bytes(changed.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(changed_map.payload.peers.len(), 0);
        if let DeviceStore::Memory(mem) = &state.store {
            mem.write()
                .await
                .devices
                .get_mut(&ws)
                .unwrap()
                .record
                .spec
                .checks
                .pop();
        }

        if let DeviceStore::Memory(mem) = &state.store {
            mem.write()
                .await
                .devices
                .get_mut(&ws)
                .unwrap()
                .record
                .status
                .check_results_complete = Some(false);
        }
        let pending = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/mesh/map/{ws}"))
                    .extension(tls_peer(ws))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let pending_map: SignedNetworkMap = serde_json::from_slice(
            &axum::body::to_bytes(pending.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(pending_map.payload.peers.len(), 0);
        if let DeviceStore::Memory(mem) = &state.store {
            mem.write()
                .await
                .devices
                .get_mut(&ws)
                .unwrap()
                .record
                .status
                .check_results_complete = Some(true);
        }

        // Flip disk.root_encrypted to Fail -> instant posture revocation!
        if let DeviceStore::Memory(mem) = &state.store {
            let mut guard = mem.write().await;
            guard
                .devices
                .get_mut(&ws)
                .unwrap()
                .record
                .status
                .check_results[0]
                .status = CheckStatus::Fail;
        }
        let revoked_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/api/v1/mesh/map/{ws}"))
                    .extension(tls_peer(ws))
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("call");
        let revoked_map: SignedNetworkMap = serde_json::from_slice(
            &axum::body::to_bytes(revoked_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("parse");
        assert_eq!(revoked_map.payload.peers, []);
        assert_eq!(revoked_map.payload.packet_rules, []);
    }
}
